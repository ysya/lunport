//! The saved hosts the person connected to most recently, which the library's Recent collection and Quick connect list first.
//! Only a connection that opened is recorded, by the host's stable id, so two hosts with the same name stay apart and a host
//! removed from the library is never shown again.
use super::DesktopCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

/// The file beside the library's state that holds the record.
const FILE: &str = "recent-connections.json";
/// How many hosts the record keeps: the most recent ones survive.
const KEEP: usize = 20;
/// The largest record the reader accepts.
const MAX_BYTES: u64 = 64 * 1024;

/// Two recordings at once would each write what the other did not see.
static WRITING: Mutex<()> = Mutex::new(());
static LAST_TMUX_UPDATE: AtomicU64 = AtomicU64::new(0);

/// The identity of a tmux session instance on one saved host. A rename does not change the instance.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TmuxIdentity {
    pub id: String,
    pub name: String,
    pub created: String,
    pub server: String,
}

impl TmuxIdentity {
    pub fn matches(&self, id: &str, created: &str, server: &str) -> bool {
        self.id == id && self.created == created && self.server == server
    }
}

/// The local position last used in a tmux session. Only this metadata is persisted.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TmuxWorkspace {
    pub session: TmuxIdentity,
    pub window_id: String,
    pub pane_id: String,
    pub updated_at: u64,
}

impl TmuxWorkspace {
    /// Captures recency before dispatching a write, since background jobs can finish out of order.
    pub fn touch(&mut self) {
        LAST_TMUX_UPDATE.fetch_max(now_ms(), Ordering::Relaxed);
        self.updated_at = LAST_TMUX_UPDATE.fetch_add(1, Ordering::Relaxed);
    }

    fn valid(&self) -> bool {
        let target = |value: &str, prefix| {
            value.strip_prefix(prefix).is_some_and(|id| {
                !id.is_empty() && id.len() <= 10 && id.bytes().all(|byte| byte.is_ascii_digit())
            })
        };
        let number = |value: &str| {
            !value.is_empty()
                && value.parse::<u64>().is_ok()
                && value.bytes().all(|byte| byte.is_ascii_digit())
        };
        target(&self.session.id, '$')
            && target(&self.window_id, '@')
            && target(&self.pane_id, '%')
            && number(&self.session.created)
            && self
                .session
                .server
                .split_once(':')
                .is_some_and(|(pid, start)| number(pid) && number(start))
            && self.session.name.len() <= 1024
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[derive(Default, Deserialize, Serialize)]
struct Record {
    version: u8,
    /// Host id → when its last connection opened, in milliseconds since the Unix epoch.
    hosts: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tmux: BTreeMap<String, TmuxWorkspace>,
}

fn read(path: &Path) -> Result<Record, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Record::default()),
        Err(_) => return Err("Could not open the recent connections.".into()),
    };
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| "Could not read the recent connections.")?;
    if text.len() as u64 > MAX_BYTES {
        return Err("The recent connections file is too large.".into());
    }
    let record: Record =
        serde_json::from_str(&text).map_err(|_| "The recent connections cannot be read.")?;
    if record.version != 1 {
        return Err("The recent connections use an unsupported format.".into());
    }
    Ok(record)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 64 && !host.chars().any(char::is_control)
}

fn trim_recent<T>(entries: &mut BTreeMap<String, T>, recency: impl Fn(&T) -> u64) {
    while entries.len() > KEEP {
        let Some(oldest) = entries
            .iter()
            .min_by_key(|(id, value)| (recency(value), std::cmp::Reverse(id.as_str())))
            .map(|(id, _)| id.clone())
        else {
            break;
        };
        entries.remove(&oldest);
    }
}

fn write(path: &Path, update: impl FnOnce(&mut Record) -> bool) -> Result<(), String> {
    let _writing = WRITING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // A damaged record starts over rather than keep every later connection out of it.
    let mut record = read(path).unwrap_or_default();
    if !update(&mut record) {
        return Ok(());
    }
    record.version = 1;
    let json = serde_json::to_vec_pretty(&record)
        .map_err(|_| "Could not encode the recent connections.")?;
    if json.len() as u64 > MAX_BYTES {
        return Err("The recent connections file is too large.".into());
    }
    crate::fsutil::atomic_write(path, &json, 0o600)
        .map_err(|_| "Could not save the recent connections.".into())
}

fn record(path: &Path, host: &str, at: u64) -> Result<(), String> {
    if !valid_host(host) {
        return Err("This host cannot be added to the recent connections.".into());
    }
    write(path, |record| {
        record.hosts.insert(host.to_owned(), at);
        trim_recent(&mut record.hosts, |at| *at);
        true
    })
}

fn remember_tmux(path: &Path, host: &str, workspace: TmuxWorkspace) -> Result<(), String> {
    if !valid_host(host) || !workspace.valid() {
        return Err("This tmux workspace cannot be added to the recent connections.".into());
    }
    write(path, |record| {
        if record
            .tmux
            .get(host)
            .is_some_and(|current| current.updated_at > workspace.updated_at)
        {
            return false;
        }
        record.tmux.insert(host.to_owned(), workspace);
        trim_recent(&mut record.tmux, |workspace| workspace.updated_at);
        true
    })
}

fn forget_tmux(path: &Path, host: &str, session: &TmuxIdentity) -> Result<(), String> {
    write(path, |record| {
        if !record.tmux.get(host).is_some_and(|workspace| {
            workspace
                .session
                .matches(&session.id, &session.created, &session.server)
        }) {
            return false;
        }
        record.tmux.remove(host);
        true
    })
}

/// The hosts of `recent` that are still in `hosts`, newest first, the same time by id.
pub fn ordered<'a>(
    recent: &HashMap<String, u64>,
    hosts: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    let mut found: Vec<(&str, u64)> = hosts
        .into_iter()
        .filter_map(|id| recent.get(id).map(|at| (id, *at)))
        .collect();
    found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    found.dedup_by(|a, b| a.0 == b.0);
    found.into_iter().map(|(id, _)| id).collect()
}

impl DesktopCore {
    fn recent_path(&self) -> Result<PathBuf, String> {
        self.state_path
            .parent()
            .map(|folder| folder.join(FILE))
            .ok_or_else(|| "The library folder is unavailable.".into())
    }

    /// When each recently connected host's last connection opened, in milliseconds since the Unix epoch.
    pub fn recent_connections(&self) -> Result<HashMap<String, u64>, String> {
        Ok(read(&self.recent_path()?)?.hosts.into_iter().collect())
    }

    /// Records that a connection to the saved host `host` opened now. A caller ignores the error: the record is optional and
    /// must never turn a connection that opened into a failure.
    pub fn record_connection(&self, host: &str) -> Result<(), String> {
        record(&self.recent_path()?, host, now_ms())
    }

    pub fn recent_tmux_workspaces(&self) -> Result<HashMap<String, TmuxWorkspace>, String> {
        Ok(read(&self.recent_path()?)?
            .tmux
            .into_iter()
            .filter(|(host, workspace)| valid_host(host) && workspace.valid())
            .collect())
    }

    pub fn recent_tmux_workspace(&self, host: &str) -> Result<Option<TmuxWorkspace>, String> {
        Ok(read(&self.recent_path()?)?
            .tmux
            .remove(host)
            .filter(TmuxWorkspace::valid))
    }

    pub fn remember_tmux_workspace(
        &self,
        host: &str,
        workspace: TmuxWorkspace,
    ) -> Result<(), String> {
        remember_tmux(&self.recent_path()?, host, workspace)
    }

    pub fn forget_tmux_workspace(&self, host: &str, session: &TmuxIdentity) -> Result<(), String> {
        forget_tmux(&self.recent_path()?, host, session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEB_1: &str = "00000000000000a1";
    const WEB_2: &str = "00000000000000a2";

    #[test]
    fn the_newest_connections_come_first_by_stable_id_and_removed_hosts_stay_out() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(FILE);
        assert!(read(&path).unwrap().hosts.is_empty());
        // Two hosts that share the name web-1 are told apart by their ids.
        record(&path, WEB_1, 20).unwrap();
        record(&path, WEB_2, 40).unwrap();
        record(&path, "00000000000000ff", 100).unwrap();
        let recent: HashMap<_, _> = read(&path).unwrap().hosts.into_iter().collect();
        assert_eq!(recent.len(), 3);
        // The host removed from the library is not listed again.
        assert_eq!(ordered(&recent, [WEB_1, WEB_2]), [WEB_2, WEB_1]);
        record(&path, WEB_1, 50).unwrap();
        let recent: HashMap<_, _> = read(&path).unwrap().hosts.into_iter().collect();
        assert_eq!(ordered(&recent, [WEB_1, WEB_2]), [WEB_1, WEB_2]);
        assert!(ordered(&recent, ["0000000000000001"]).is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn tmux_workspaces_coexist_with_earlier_records_and_stale_updates() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(FILE);
        std::fs::write(&path, r#"{"version":1,"hosts":{"00000000000000a1":4}}"#).unwrap();
        assert!(read(&path).unwrap().tmux.is_empty());
        let mut location = TmuxWorkspace {
            session: TmuxIdentity {
                id: "$1".into(),
                name: "main".into(),
                created: "2".into(),
                server: "3:4".into(),
            },
            window_id: "@2".into(),
            pane_id: "%3".into(),
            updated_at: 6,
        };
        remember_tmux(&path, WEB_1, location.clone()).unwrap();
        let written = location.clone();
        location.pane_id = "%4".into();
        location.updated_at = 5;
        remember_tmux(&path, WEB_1, location.clone()).unwrap();
        assert_eq!(read(&path).unwrap().tmux[WEB_1], written);
        record(&path, WEB_2, 4).unwrap();
        assert_eq!(read(&path).unwrap().hosts.len(), 2);
        assert_eq!(read(&path).unwrap().tmux[WEB_1], written);
        location.session.server = "5:6".into();
        forget_tmux(&path, WEB_1, &location.session).unwrap();
        assert_eq!(read(&path).unwrap().tmux[WEB_1], written);
        let mut renamed = written.session;
        renamed.name = "logs".into();
        forget_tmux(&path, WEB_1, &renamed).unwrap();
        assert!(read(&path).unwrap().tmux.is_empty());
        assert_eq!(read(&path).unwrap().hosts.len(), 2);
        location.pane_id = "%2\n".into();
        assert!(remember_tmux(&path, WEB_1, location).is_err());
    }

    #[test]
    fn only_the_twenty_most_recent_hosts_are_kept_and_a_damaged_record_starts_over() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(FILE);
        for n in 0..25u64 {
            record(&path, &format!("{n:016x}"), 1_000 + n).unwrap();
        }
        let hosts = read(&path).unwrap().hosts;
        assert_eq!(hosts.len(), KEEP);
        assert!(!hosts.contains_key(&format!("{:016x}", 4)));
        assert!(hosts.contains_key(&format!("{:016x}", 5)));
        assert!(hosts.contains_key(&format!("{:016x}", 24)));
        std::fs::write(&path, "not json").unwrap();
        assert!(read(&path).is_err());
        record(&path, WEB_1, 7).unwrap();
        assert_eq!(
            read(&path).unwrap().hosts.into_iter().collect::<Vec<_>>(),
            [(WEB_1.to_owned(), 7)]
        );
        assert!(record(&path, "", 8).is_err());
        assert!(record(&path, "web\n1", 8).is_err());
        std::fs::write(&path, r#"{"version":2,"hosts":{}}"#).unwrap();
        assert!(read(&path).is_err());
    }
}
