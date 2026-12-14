//! What syncing settled by itself, kept on this device until the person has read it. The file beside the library's state survives a
//! restart, so what happened in the background is still there to read. It belongs to one library: another one signed in to on this
//! device never shows it.
use crate::{
    error::AppError,
    sync::{env::SyncEnv, record_runtime},
};
use serde::{Deserialize, Serialize};
use std::{io::Read, path::PathBuf, sync::Mutex};

const FILE: &str = "sync-notices.json";
/// The most notices kept; the oldest go first.
const KEEP: usize = 50;
/// The largest file the reader accepts.
const MAX_BYTES: u64 = 256 * 1024;
/// Two writes at once would each drop what the other did not see.
static WRITING: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Record {
    Host,
    Group,
}

/// One thing a merge decided that the person did not ask for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum Settled {
    /// One device deleted the record while another changed it.
    Kept { record: Record, name: String, deleted_here: bool },
    /// Two devices gave two records one name.
    Renamed { record: Record, from: String, to: String },
    /// The record was put in `group`, which another device deleted; `to` is the group it is in now.
    Moved { record: Record, name: String, group: String, to: Option<String> },
    /// The group was moved into `into` while another device moved that one into it; `to` is the group it is in now.
    MoveUndone { name: String, into: String, to: Option<String> },
    /// One device deleted a host while another made it a jump host of this record, which is left as it is. `jump` is the deleted
    /// host's name where this device still had it.
    JumpLost { record: Record, name: String, jump: Option<String> },
}

impl Record {
    fn word(self) -> &'static str {
        match self {
            Self::Host => "Host",
            Self::Group => "Group",
        }
    }
}
impl Settled {
    /// The notice as the person reads it.
    pub fn sentence(&self) -> String {
        let place = |to: &Option<String>| to.as_ref().map_or_else(|| "out of any Group".to_owned(), |to| format!("to “{to}”"));
        match self {
            Self::Kept { record, name, deleted_here: true } => {
                format!("{} “{name}” was deleted on this device, but another device had changed it, so it was kept. Delete it again if you no longer need it.", record.word())
            }
            Self::Kept { record, name, deleted_here: false } => {
                format!("{} “{name}” was deleted on another device, but you had changed it on this one, so it was kept.", record.word())
            }
            Self::Renamed { record, from, to } => {
                format!("Two devices each have a {} named “{from}”. The one saved later, on this device, is now “{to}”.", record.word())
            }
            Self::Moved { record, name, group, to } => {
                format!("Group “{group}” was deleted, so {} “{name}” was moved {}. Its connection settings stay the same.", record.word(), place(to))
            }
            Self::MoveUndone { name, into, to } => {
                format!("Groups “{name}” and “{into}” were moved into each other on two devices. The later move was undone: “{name}” went back {}.", place(to))
            }
            Self::JumpLost { record, name, jump } => {
                let jump = jump.as_ref().map(|jump| format!("“{jump}”"));
                match record {
                    Record::Host => format!(
                        "Host “{name}” connects through {}, which was deleted, so it cannot connect. Edit “{name}” and choose another jump host, or remove it.",
                        jump.as_deref().unwrap_or("another Host")
                    ),
                    Record::Group => format!(
                        "Group “{name}” sets {} as a jump host, which was deleted, so Hosts that use it cannot connect. Edit Group “{name}” and choose another jump host, or remove it.",
                        jump.as_deref().unwrap_or("a Host")
                    ),
                }
            }
        }
    }
}

/// One notice waiting to be read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub id: String,
    pub at_ms: u64,
    pub settled: Settled,
}
/// A notice as a page shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Shown {
    pub id: String,
    pub text: String,
}
#[derive(Serialize, Deserialize)]
struct Saved {
    version: u8,
    /// The library the notices are about.
    vault: String,
    notices: Vec<Notice>,
}

fn path(env: &SyncEnv) -> PathBuf {
    env.state_path.with_file_name(FILE)
}
fn vault(env: &SyncEnv) -> Option<String> {
    let core = env.runtime.core.lock().unwrap();
    let state = record_runtime::active_state(&core).ok()?;
    state.local.central_projection.as_ref().map(|ledger| ledger.vault.clone())
}
/// The notices saved for `vault`. A file that cannot be read holds none: it is about things that are already settled.
fn read(env: &SyncEnv, vault: &str) -> Vec<Notice> {
    let mut text = String::new();
    let saved = std::fs::File::open(path(env))
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_string(&mut text))
        .ok()
        .filter(|read| *read as u64 <= MAX_BYTES)
        .and_then(|_| serde_json::from_str::<Saved>(&text).ok());
    saved.filter(|saved| saved.version == 1 && saved.vault == vault).map_or_else(Vec::new, |saved| saved.notices)
}
fn write(env: &SyncEnv, vault: String, notices: Vec<Notice>) -> Result<(), AppError> {
    let failed = || AppError::Other("Could not save the sync notices.".into());
    let json = serde_json::to_vec(&Saved { version: 1, vault, notices }).map_err(|_| failed())?;
    crate::fsutil::atomic_write(&path(env), &json, 0o600).map_err(|_| failed())
}

/// Adds what a merge settled. The library is saved by then, so a notice that cannot be kept never fails the sync.
pub(super) fn add(env: &SyncEnv, settled: &[Settled]) {
    let Some(vault) = vault(env).filter(|_| !settled.is_empty()) else {
        return;
    };
    let _writing = WRITING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut notices = read(env, &vault);
    for settled in settled {
        let Ok(id) = super::crypto::random_id(16) else { return };
        notices.push(Notice { id, at_ms: env.clock.now_ms(), settled: settled.clone() });
    }
    let over = notices.len().saturating_sub(KEEP);
    notices.drain(..over);
    let _ = write(env, vault, notices);
}
/// The notices of the library `vault` that the person has not dismissed, the oldest first.
pub(super) fn shown(env: &SyncEnv, vault: &str) -> Vec<Shown> {
    read(env, vault).into_iter().map(|notice| Shown { text: notice.settled.sentence(), id: notice.id }).collect()
}
#[cfg(test)]
pub(super) fn list(env: &SyncEnv) -> Vec<Notice> {
    vault(env).map_or_else(Vec::new, |vault| read(env, &vault))
}
/// Drops the notices the person has read.
pub(crate) fn dismiss(env: &SyncEnv, ids: &[String]) -> Result<(), AppError> {
    let Some(vault) = vault(env) else {
        return Ok(());
    };
    let _writing = WRITING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut notices = read(env, &vault);
    let before = notices.len();
    notices.retain(|notice| !ids.contains(&notice.id));
    if notices.len() == before {
        return Ok(());
    }
    write(env, vault, notices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::record_import::central_local::tests::fixture;

    fn renamed(n: usize) -> Settled {
        Settled::Renamed { record: Record::Host, from: "web-1".into(), to: format!("web-1-{n}") }
    }

    #[test]
    fn notices_outlive_a_restart_and_only_the_latest_are_kept() {
        let d = fixture();
        assert!(list(&d.env()).is_empty());
        add(&d.env(), &[]);
        assert!(!path(&d.env()).exists(), "nothing settled writes nothing");
        for n in 0..KEEP + 2 {
            add(&d.env(), &[renamed(n)]);
        }
        let kept = list(&d.env());
        let status = crate::sync::central::controller::status(&d.env()).unwrap();
        assert_eq!(status.notices.iter().map(|shown| &shown.id).collect::<Vec<_>>(), kept.iter().map(|notice| &notice.id).collect::<Vec<_>>());
        assert_eq!(status.notices[0].text, renamed(2).sentence());
        assert_eq!((kept.len(), &kept[0].settled, &kept[KEEP - 1].settled), (KEEP, &renamed(2), &renamed(KEEP + 1)));
        dismiss(&d.env(), &kept[..KEEP - 1].iter().map(|notice| notice.id.clone()).collect::<Vec<_>>()).unwrap();
        assert_eq!(list(&d.env()), kept[KEEP - 1..]);
    }

    #[test]
    fn another_librarys_notices_and_an_unreadable_file_show_nothing() {
        let d = fixture();
        write(&d.env(), "f".repeat(64), vec![Notice { id: "1".repeat(32), at_ms: 1, settled: renamed(2) }]).unwrap();
        assert!(list(&d.env()).is_empty());
        add(&d.env(), &[renamed(3)]);
        assert_eq!(list(&d.env()).len(), 1, "they go when this library has something to say");
        std::fs::write(path(&d.env()), b"not json").unwrap();
        assert!(list(&d.env()).is_empty());
    }

    #[test]
    fn a_notice_says_what_happened_and_where_the_record_is_now() {
        let moved = |to: Option<&str>| Settled::Moved { record: Record::Host, name: "web-1".into(), group: "team".into(), to: to.map(Into::into) }.sentence();
        assert_eq!(moved(Some("company")), "Group “team” was deleted, so Host “web-1” was moved to “company”. Its connection settings stay the same.");
        assert!(moved(None).contains("was moved out of any Group."));
        assert!(renamed(2).sentence().ends_with("is now “web-1-2”."));
        let lost = |record, jump: Option<&str>| Settled::JumpLost { record, name: "web-1".into(), jump: jump.map(Into::into) }.sentence();
        assert_eq!(lost(Record::Host, Some("bastion")), "Host “web-1” connects through “bastion”, which was deleted, so it cannot connect. Edit “web-1” and choose another jump host, or remove it.");
        assert!(lost(Record::Host, None).starts_with("Host “web-1” connects through another Host, which was deleted, so"));
        assert_eq!(lost(Record::Group, Some("bastion")), "Group “web-1” sets “bastion” as a jump host, which was deleted, so Hosts that use it cannot connect. Edit Group “web-1” and choose another jump host, or remove it.");
    }
}
