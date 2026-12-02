//! Whether a saved host can be reached from this computer. No login, trust or credential IO.
use super::*;
use crate::{
    connection_probe::{self, ProbeResult, ProbeStatus},
    session::transports::{self as google, IapProbeView},
};

/// What a check found, in the sentences the editor shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionCheck {
    pub label: String,
    pub reachable: bool,
    pub checked_at_ms: u64,
    pub elapsed_ms: u64,
    /// The host connects through a jump host, which a port check does not follow.
    pub via_jump: bool,
}

impl ConnectionCheck {
    /// When the check ended, in this computer's time, and how long it took.
    pub fn summary(&self) -> String {
        let ended = std::time::UNIX_EPOCH + std::time::Duration::from_millis(self.checked_at_ms);
        format!(
            "Checked {} · {} ms total",
            chrono::DateTime::<chrono::Local>::from(ended).format("%H:%M:%S"),
            self.elapsed_ms
        )
    }
}

fn timed(reached: &str, latency_ms: Option<u64>) -> String {
    match latency_ms {
        Some(ms) => format!("{reached} · {ms} ms"),
        None => reached.into(),
    }
}

impl From<ProbeResult> for ConnectionCheck {
    fn from(found: ProbeResult) -> Self {
        let label = match found.status {
            ProbeStatus::Reachable => timed("Port reachable", found.latency_ms),
            ProbeStatus::Refused => "Connection refused".into(),
            ProbeStatus::TimedOut => "Connection timed out".into(),
            ProbeStatus::DnsFailed => "Could not resolve this address".into(),
            ProbeStatus::RequiresJump => "Uses a jump host".into(),
            ProbeStatus::SettingsChanged => "Connection settings changed — check again".into(),
            ProbeStatus::Failed => "Could not reach this port".into(),
        };
        Self {
            label,
            reachable: found.status == ProbeStatus::Reachable,
            checked_at_ms: found.checked_at_ms,
            elapsed_ms: found.elapsed_ms,
            via_jump: found.status == ProbeStatus::RequiresJump,
        }
    }
}

impl From<IapProbeView> for ConnectionCheck {
    fn from(found: IapProbeView) -> Self {
        let reachable = found.status == "reachable";
        let label = if reachable {
            timed("Reachable through IAP", found.latency_ms)
        } else {
            found.message.unwrap_or_else(|| {
                if found.status == "denied" {
                    "IAP refused this Google account.".into()
                } else {
                    "Could not reach the instance's port through IAP.".into()
                }
            })
        };
        Self {
            label,
            reachable,
            checked_at_ms: found.checked_at_ms,
            elapsed_ms: found.elapsed_ms,
            via_jump: false,
        }
    }
}

impl DesktopCore {
    /// Check the saved host as it is now: through its Google Cloud IAP route when it has one, else at its TCP port.
    pub fn check_host_connection(
        &self,
        runtime: &tokio::runtime::Handle,
        host: &EditableHost,
    ) -> Result<ConnectionCheck, String> {
        let state = self
            .with_env(|env| record_runtime::snapshot(env).map(|(state, _)| state))
            .map_err(|e| e.to_string())?;
        if crate::sync::transports::get(&state, &host.id).is_some() {
            let probe = google::probe_target(&state, &host.id)?;
            let tokens = self.terminal_services().gcp.tokens();
            return runtime
                .block_on(google::probe_saved(probe, tokens))
                .map(Into::into);
        }
        runtime
            .block_on(connection_probe::check_saved(host.id.clone(), |id| {
                self.with_env(|env| connection_probe::saved_target(env, id))
            }))
            .map(Into::into)
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_core::tests::open_fixture;
    use crate::sync::testkit::MemKeychain;
    use std::sync::Arc;

    #[test]
    fn a_port_check_reports_the_saved_port_and_declines_to_follow_a_jump_host() {
        let root = tempfile::tempdir().unwrap();
        let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
        // A handle drives network IO only on a runtime with its own worker threads, as the desktop's has.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut draft = HostDraft {
            alias: "web-1".into(),
            hostname: "127.0.0.1".into(),
            user: "frank".into(),
            port: listener.local_addr().unwrap().port(),
        };
        core.create_host(&draft).unwrap();
        let host = core.snapshot().unwrap().hosts.remove(0);
        assert!(!host.iap_route);
        let found = core.check_host_connection(runtime.handle(), &host).unwrap();
        assert!(found.reachable && !found.via_jump);
        assert!(found.label.starts_with("Port reachable · "));
        assert!(found.summary().starts_with("Checked "));
        assert!(found.summary().ends_with(" ms total"));
        drop(listener);
        let found = core.check_host_connection(runtime.handle(), &host).unwrap();
        assert_eq!(found.label, "Connection refused");
        assert!(!found.reachable);

        draft.alias = "web-2".into();
        core.save_host_details(
            None,
            &draft,
            &HostDetails {
                jump: vec![host.id.clone()],
                ..Default::default()
            },
            HostAuthentication::Keep,
        )
        .unwrap();
        let snapshot = core.snapshot().unwrap();
        let routed = snapshot.hosts.iter().find(|h| h.id != host.id).unwrap();
        let found = core.check_host_connection(runtime.handle(), routed).unwrap();
        assert_eq!(found.label, "Uses a jump host");
        assert!(found.via_jump && !found.reachable);
    }

    #[test]
    fn check_results_use_the_sentences_of_the_port_and_iap_checks() {
        let iap = |status: &str, latency_ms, message: Option<&str>| {
            ConnectionCheck::from(IapProbeView {
                status: status.into(),
                latency_ms,
                elapsed_ms: 40,
                checked_at_ms: 0,
                message: message.map(str::to_owned),
            })
        };
        let reached = iap("reachable", Some(12), None);
        assert_eq!(reached.label, "Reachable through IAP · 12 ms");
        assert!(reached.reachable);
        assert_eq!(
            iap("denied", None, None).label,
            "IAP refused this Google account."
        );
        assert_eq!(
            iap("unreachable", None, None).label,
            "Could not reach the instance's port through IAP."
        );
        assert_eq!(
            iap("unreachable", None, Some("IAP did not answer in time.")).label,
            "IAP did not answer in time."
        );
    }
}
