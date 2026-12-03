//! Read the selected profile's AI activity and saved access settings.
use super::DesktopCore;
use crate::{mcp, sync::record_runtime};

pub use crate::mcp::{LocalAccess, McpActivityLog};

/// A recorded time as the AI activity page reads it, in this computer's time zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedTime {
    /// The heading of its day: Today, Yesterday, else the date, with its year when that is not the current one.
    pub day: String,
    /// The time of day to the second, as an entry's row gives it.
    pub clock: String,
    /// The time of day to the minute, as the latest entry's summary gives it.
    pub minutes: String,
    /// The date and the time with its zone, as an entry's details give it.
    pub full: String,
}

/// `ms` (milliseconds since the epoch) as the AI activity page reads it on the day `now_ms`; `None` when it cannot be a date.
pub fn recorded_time(ms: u64, now_ms: u64) -> Option<RecordedTime> {
    recorded_in(ms, now_ms, &chrono::Local)
}

fn recorded_in<Zone: chrono::TimeZone>(ms: u64, now_ms: u64, zone: &Zone) -> Option<RecordedTime> {
    use chrono::{Datelike, Offset};
    let at = |ms: u64| {
        (ms > 0)
            .then(|| chrono::DateTime::from_timestamp_millis(i64::try_from(ms).ok()?))
            .flatten()
            .map(|time| time.with_timezone(zone))
    };
    let time = at(ms)?;
    let today = at(now_ms).map(|now| now.date_naive());
    let date = time.date_naive();
    let day = if Some(date) == today {
        "Today".to_owned()
    } else if today.and_then(|today| today.pred_opt()) == Some(date) {
        "Yesterday".to_owned()
    } else if today.is_some_and(|today| today.year() == date.year()) {
        date.format("%a, %b %-d").to_string()
    } else {
        date.format("%a, %b %-d, %Y").to_string()
    };
    let seconds = time.offset().fix().local_minus_utc();
    let zone = match (seconds.abs() / 3600, seconds.abs() % 3600 / 60) {
        (0, 0) => "UTC".to_owned(),
        (hours, 0) => format!("GMT{}{hours}", if seconds < 0 { '-' } else { '+' }),
        (hours, minutes) => format!("GMT{}{hours}:{minutes:02}", if seconds < 0 { '-' } else { '+' }),
    };
    let time = time.naive_local();
    Some(RecordedTime {
        day,
        clock: time.format("%I:%M:%S %p").to_string(),
        minutes: time.format("%I:%M %p").to_string(),
        full: format!("{} {zone}", time.format("%b %-d, %Y %-I:%M:%S %p")),
    })
}

impl DesktopCore {
    /// The profile's AI policy, the requests that wait for the person and the audit log.
    pub(crate) fn ai_runtime(&self) -> Result<&std::sync::Arc<mcp::McpRuntime>, String> {
        let root = self.settings_root().map_err(|e| e.to_string())?;
        Ok(self
            .ai
            .get_or_init(|| std::sync::Arc::new(mcp::McpRuntime::open(root))))
    }

    pub fn saved_ai_activity(&self, since: Option<u64>) -> Result<McpActivityLog, String> {
        Ok(self.ai_runtime()?.activity(since))
    }

    pub fn saved_ai_access(&self) -> Result<LocalAccess, String> {
        self.with_env(|env| {
            let state = record_runtime::snapshot(env)?.0;
            mcp::saved_access(self.settings_root()?, &state)
        })
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_core::{tests::open_fixture, HostDraft};
    use crate::sync::testkit::MemKeychain;
    use std::sync::Arc;

    #[test]
    fn a_recorded_time_reads_by_its_day_in_the_zone_it_is_shown_in() {
        let zone = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
        // 2026-12-04 09:41:00 at UTC+8, and the same day's afternoon.
        let at = 1_796_348_460_000;
        let now = at + 5 * 3600 * 1000;
        let time = recorded_in(at, now, &zone).unwrap();
        assert_eq!(time.day, "Today");
        assert_eq!(time.clock, "09:41:00 AM");
        assert_eq!(time.minutes, "09:41 AM");
        assert_eq!(time.full, "Dec 4, 2026 9:41:00 AM GMT+8");
        assert_eq!(recorded_in(at, now + 24 * 3600 * 1000, &zone).unwrap().day, "Yesterday");
        assert_eq!(recorded_in(at, now + 3 * 24 * 3600 * 1000, &zone).unwrap().day, "Fri, Dec 4");
        assert_eq!(recorded_in(at, now + 40 * 24 * 3600 * 1000, &zone).unwrap().day, "Fri, Dec 4, 2026");
        let india = chrono::FixedOffset::west_opt(-(5 * 3600 + 1800)).unwrap();
        assert!(recorded_in(at, now, &india).unwrap().full.ends_with("GMT+5:30"));
        assert!(recorded_in(at, now, &chrono::Utc).unwrap().full.ends_with("UTC"));
        assert_eq!(recorded_in(0, now, &zone), None);
    }

    #[test]
    fn reads_this_librarys_saved_grants_and_only_ai_entries_from_the_profile_log() {
        let dir = tempfile::tempdir().unwrap();
        let owner = open_fixture(dir.path(), Arc::new(MemKeychain::default())).unwrap();
        owner
            .create_host(&HostDraft {
                alias: "web-1".into(),
                hostname: "web-1.example.com".into(),
                user: "frank".into(),
                port: 22,
            })
            .unwrap();
        let id = owner.snapshot().unwrap().hosts.remove(0).id;
        std::fs::write(dir.path().join("mcp-policy.json"), serde_json::json!({
            "enabled":true,"allowed_hosts":[id,"removed-host"],
            "allowed_groups":["another-device/local/other"],"allowed_databases":["another-device/database/other"]
        }).to_string()).unwrap();
        let access = owner.saved_ai_access().unwrap();
        assert!(access.enabled);
        assert_eq!(access.hosts, ["web-1"]);
        assert!(access.groups.is_empty() && access.databases.is_empty());

        let log = dir.path().join("session-log.jsonl");
        let entries = ["mcp", "connect", "deploy"]
            .map(|client| {
                serde_json::to_string(&mcp::McpAuditEntry {
                    client: client.into(),
                    id: client.into(),
                    command: "history".into(),
                    detail: Some("discarded output".into()),
                    ..Default::default()
                })
                .unwrap()
            })
            .join("\n");
        std::fs::write(&log, &entries).unwrap();
        let activity = owner.saved_ai_activity(None).unwrap();
        let history = activity.entries.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, "mcp");
        assert!(history[0].detail.is_none());
        assert!(owner
            .saved_ai_activity(Some(activity.revision))
            .unwrap()
            .entries
            .is_none());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), entries);
    }
}
