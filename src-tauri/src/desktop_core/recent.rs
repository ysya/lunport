//! The saved hosts the person connected to most recently, which the library's Recent collection and Quick connect list first.
//! Only a connection that opened is recorded, by the host's stable id, so two hosts with the same name stay apart and a host
//! removed from the library is never shown again.
use super::DesktopCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The file beside the library's state that holds the record.
const FILE: &str = "recent-connections.json";
/// How many hosts the record keeps: the most recent ones survive.
const KEEP: usize = 20;
/// The largest record the reader accepts.
const MAX_BYTES: u64 = 64 * 1024;

/// Two recordings at once would each write what the other did not see.
static WRITING: Mutex<()> = Mutex::new(());

#[derive(Default, Deserialize, Serialize)]
struct Record {
    version: u8,
    /// Host id → when its last connection opened, in milliseconds since the Unix epoch.
    hosts: BTreeMap<String, u64>,
}

fn read(path: &Path) -> Result<BTreeMap<String, u64>, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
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
    Ok(record.hosts)
}

/// Adds `host` at `at` and keeps only the most recent hosts.
fn remember(hosts: &mut BTreeMap<String, u64>, host: &str, at: u64) {
    hosts.insert(host.to_owned(), at);
    while hosts.len() > KEEP {
        let oldest = hosts
            .iter()
            .min_by_key(|(id, at)| (**at, std::cmp::Reverse((*id).clone())))
            .map(|(id, _)| id.clone());
        match oldest {
            Some(id) => hosts.remove(&id),
            None => break,
        };
    }
}

fn record(path: &Path, host: &str, at: u64) -> Result<(), String> {
    if host.is_empty() || host.len() > 64 || host.chars().any(char::is_control) {
        return Err("This host cannot be added to the recent connections.".into());
    }
    let _writing = WRITING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // A damaged record starts over rather than keep every later connection out of it.
    let mut hosts = read(path).unwrap_or_default();
    remember(&mut hosts, host, at);
    let json = serde_json::to_vec_pretty(&Record { version: 1, hosts })
        .map_err(|_| "Could not encode the recent connections.")?;
    crate::fsutil::atomic_write(path, &json, 0o600)
        .map_err(|_| "Could not save the recent connections.".into())
}

/// The hosts of `recent` that are still in `hosts`, newest first, the same time by id.
pub fn ordered<'a>(recent: &HashMap<String, u64>, hosts: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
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
        Ok(read(&self.recent_path()?)?.into_iter().collect())
    }

    /// Records that a connection to the saved host `host` opened now. A caller ignores the error: the record is optional and
    /// must never turn a connection that opened into a failure.
    pub fn record_connection(&self, host: &str) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        record(&self.recent_path()?, host, now)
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
        assert!(read(&path).unwrap().is_empty());
        // Two hosts that share the name web-1 are told apart by their ids.
        record(&path, WEB_1, 20).unwrap();
        record(&path, WEB_2, 40).unwrap();
        record(&path, "00000000000000ff", 100).unwrap();
        let recent: HashMap<_, _> = read(&path).unwrap().into_iter().collect();
        assert_eq!(recent.len(), 3);
        // The host removed from the library is not listed again.
        assert_eq!(ordered(&recent, [WEB_1, WEB_2]), [WEB_2, WEB_1]);
        record(&path, WEB_1, 50).unwrap();
        let recent: HashMap<_, _> = read(&path).unwrap().into_iter().collect();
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
    fn only_the_twenty_most_recent_hosts_are_kept_and_a_damaged_record_starts_over() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(FILE);
        for n in 0..25u64 {
            record(&path, &format!("{n:016x}"), 1_000 + n).unwrap();
        }
        let hosts = read(&path).unwrap();
        assert_eq!(hosts.len(), KEEP);
        assert!(!hosts.contains_key(&format!("{:016x}", 4)));
        assert!(hosts.contains_key(&format!("{:016x}", 5)));
        assert!(hosts.contains_key(&format!("{:016x}", 24)));
        std::fs::write(&path, "not json").unwrap();
        assert!(read(&path).is_err());
        record(&path, WEB_1, 7).unwrap();
        assert_eq!(read(&path).unwrap().into_iter().collect::<Vec<_>>(), [(WEB_1.to_owned(), 7)]);
        assert!(record(&path, "", 8).is_err());
        assert!(record(&path, "web\n1", 8).is_err());
        std::fs::write(&path, r#"{"version":2,"hosts":{}}"#).unwrap();
        assert!(read(&path).is_err());
    }
}
