//! Read the selected profile's AI activity and saved access settings.
use super::DesktopCore;
use crate::{mcp, sync::record_runtime};

pub use crate::mcp::{LocalAccess, McpActivityLog};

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
