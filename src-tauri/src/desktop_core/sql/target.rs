//! The saved database and each effective SSH hop bound to a native console challenge.
use super::{databases, label, SavedDatabase};
use crate::session::record_pin::PinReceipt;
use crate::sync::records_v3::{StoredHostKey, SyncStateV3};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

/// Receipts are shared only inside one prepare attempt, after successful durable writes.
#[derive(Clone, Default)]
pub(in crate::desktop_core) struct PinReceipts(Arc<Mutex<HashMap<String, PinReceipt>>>);

impl PinReceipts {
    pub(in crate::desktop_core) fn record(&self, host: &crate::ssh::HostId, receipt: PinReceipt) {
        self.0
            .lock()
            .unwrap()
            .insert(host.as_str().to_owned(), receipt);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct BoundHop {
    id: String,
    alias: String,
    hostname: String,
    port: u16,
    user: String,
    auth: crate::sync::records_v3::AuthKind,
    key: Option<String>,
    transport: Option<crate::sync::transports::HostTransport>,
    readiness: crate::sync::record_repository::HostReadiness,
}

#[derive(Clone, PartialEq, Eq)]
struct RouteIdentity {
    hops: Vec<(BoundHop, Option<StoredHostKey>)>,
}

impl RouteIdentity {
    fn capture(state: &SyncStateV3, host_id: &str) -> Result<Self, String> {
        let route = crate::sync::record_repository::resolve_host_chain(state, host_id)
            .map_err(|_| "The database's SSH route is unavailable.".to_string())?;
        Ok(Self {
            hops: route
                .into_iter()
                .map(|host| {
                    let transport = crate::sync::transports::get(state, &host.host.id);
                    let payload = host.effective_payload;
                    (
                        BoundHop {
                            id: host.host.id,
                            alias: payload.alias,
                            hostname: payload.hostname,
                            port: payload.port,
                            user: payload.user,
                            auth: payload.auth,
                            key: payload.key_id,
                            transport,
                            readiness: host.readiness,
                        },
                        host.host.payload.host_key,
                    )
                })
                .collect(),
        })
    }

    fn matches_connection(&self, live: &Self, pins: &PinReceipts) -> bool {
        let receipts = pins.0.lock().unwrap();
        self.hops.len() == live.hops.len()
            && self
                .hops
                .iter()
                .zip(&live.hops)
                .all(|((hop, pin), (current, current_pin))| {
                    hop == current
                        && match receipts.get(&hop.id) {
                            Some(receipt) => {
                                pin == &receipt.previous
                                    && current_pin.as_ref() == Some(&receipt.current)
                            }
                            None => pin == current_pin,
                        }
                })
    }

    pub(super) fn description(&self) -> String {
        self.hops
            .iter()
            .map(|(h, _)| {
                let user = if h.user.is_empty() {
                    String::new()
                } else {
                    format!("{}@", label(&h.user))
                };
                format!(
                    "{} ({user}{}:{})",
                    label(&h.alias),
                    label(&h.hostname),
                    h.port
                )
            })
            .collect::<Vec<_>>()
            .join(" → ")
    }
}

/// The SSH route of an editor draft whose connection is tested before the draft is saved.
#[derive(Clone)]
pub(in crate::desktop_core) struct DraftRoute {
    host: String,
    route: RouteIdentity,
    pub(in crate::desktop_core) pins: PinReceipts,
}

impl DraftRoute {
    pub(in crate::desktop_core) fn capture(state: &SyncStateV3, host: &str) -> Result<Self, String> {
        Ok(Self {
            host: host.to_owned(),
            route: RouteIdentity::capture(state, host)?,
            pins: PinReceipts::default(),
        })
    }

    pub(in crate::desktop_core) fn host(&self) -> &str {
        &self.host
    }

    /// Accept only the hops captured for this test and the pins this test committed.
    pub(in crate::desktop_core) fn check(&self, state: &SyncStateV3) -> Result<(), String> {
        let live = RouteIdentity::capture(state, &self.host)?;
        if self.route.matches_connection(&live, &self.pins) {
            Ok(())
        } else {
            Err("The route host changed. Test the connection again.".into())
        }
    }

    pub(in crate::desktop_core) fn description(&self) -> String {
        format!("Via {}", self.route.description())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(in crate::desktop_core) struct Target {
    pub(in crate::desktop_core) db: SavedDatabase,
    pub(in crate::desktop_core) rds: Option<crate::session::rds::RdsConnection>,
    route: Option<RouteIdentity>,
}

/// The saved target and the pin changes committed by this particular opening.
#[derive(Clone)]
pub(in crate::desktop_core) struct RouteAttempt {
    pub(in crate::desktop_core) saved: Target,
    pub(in crate::desktop_core) pins: PinReceipts,
}

impl RouteAttempt {
    pub(super) fn new(saved: Target) -> Self {
        Self {
            saved,
            pins: PinReceipts::default(),
        }
    }

    pub(in crate::desktop_core) fn check(&self, state: &SyncStateV3) -> Result<Target, String> {
        let live = Target::read(state, &self.saved.db.id)?;
        if self.saved.matches_connection(&live, &self.pins) {
            Ok(live)
        } else {
            Err("The database or its route changed. Reconnect to review the saved target.".into())
        }
    }

    pub(super) fn checked_library(&self, read: super::Library) -> super::Library {
        let attempt = self.clone();
        Arc::new(move || {
            let current = read()?;
            attempt.check(&current)?;
            Ok(current)
        })
    }
}

impl Target {
    pub(super) fn read(state: &SyncStateV3, id: &str) -> Result<Self, String> {
        let db = databases::view(state)
            .into_iter()
            .map(|r| r.database)
            .find(|db| db.id == id)
            .ok_or("This database is no longer in the library.")?;
        let route = db
            .route_host()
            .map(|host| RouteIdentity::capture(state, host))
            .transpose()?;
        let rds = match db.server.as_ref() {
            Some(server) => crate::session::rds::RdsConnection::resolve(server, None)?,
            None => None,
        };
        Ok(Self { db, route, rds })
    }

    pub(super) fn matches_connection(&self, live: &Self, pins: &PinReceipts) -> bool {
        self.db == live.db
            && self.rds == live.rds
            && match (&self.route, &live.route) {
                (Some(route), Some(other)) => route.matches_connection(other, pins),
                (None, None) => true,
                _ => false,
            }
    }

    pub(super) fn route_label(&self) -> String {
        if let Some(id) = self.db.rds().and_then(|t| t.ssm_instance.as_deref()) {
            return format!(" · AWS SSM · {}", label(id));
        }
        self.route
            .as_ref()
            .map(|route| format!(" · Via {}", route.description()))
            .unwrap_or_default()
    }

    pub(super) fn description(&self) -> String {
        let destination = if self.db.is_cloud_sql() {
            let account = self
                .db
                .account
                .as_deref()
                .map(label)
                .unwrap_or_else(|| "active Google account".into());
            let profile = self
                .db
                .profile
                .as_deref()
                .map(|name| format!(" · Google Cloud profile {}", label(name)))
                .unwrap_or_default();
            format!("{} · {account}{profile}", label(&self.db.connection_name()))
        } else if let Some(server) = &self.db.server {
            format!(
                "{}@{}:{}",
                label(&server.user),
                label(&server.host),
                server.port
            )
        } else {
            label(&self.db.name)
        };
        format!(
            "{} · {destination} · Database {}{}",
            label(&self.db.name),
            label(&self.db.default_database),
            self.route_label()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        session::record_pin::PinReceipt,
        sync::{
            record_repository::HostReadiness,
            records_v3::{AuthKind, StoredHostKey},
        },
    };

    fn pin(label: &str) -> StoredHostKey {
        StoredHostKey {
            algorithm: "ssh-ed25519".into(),
            public_key: label.into(),
            fingerprint: label.into(),
            pinned_at_ms: 1,
            pinned_by_device_id: "fixture".into(),
        }
    }

    fn route(pin: Option<StoredHostKey>) -> RouteIdentity {
        RouteIdentity {
            hops: vec![(
                BoundHop {
                    id: "web-1".into(),
                    alias: "web-1".into(),
                    hostname: "web-1.example.com".into(),
                    port: 22,
                    user: "frank".into(),
                    auth: AuthKind::Password,
                    key: None,
                    transport: None,
                    readiness: HostReadiness::Ready,
                },
                pin,
            )],
        }
    }

    #[test]
    fn only_the_attempts_committed_transition_can_change_the_bound_pin() {
        for previous in [None, Some(pin("old"))] {
            let receipts = PinReceipts::default();
            let before = route(previous.clone());
            let replacement = pin("new");
            let after = route(Some(replacement.clone()));
            let receipt = PinReceipt {
                previous,
                current: replacement.clone(),
            };
            assert!(before.matches_connection(&before, &receipts));
            assert!(!before.matches_connection(&after, &receipts));
            receipts.record(&"other-hop".into(), receipt.clone());
            assert!(!before.matches_connection(&after, &receipts));
            receipts.record(&"web-1".into(), receipt);
            assert!(before.matches_connection(&after, &receipts));
            assert!(!before.matches_connection(&before, &receipts));
            let recreated = StoredHostKey {
                pinned_at_ms: 2,
                ..replacement
            };
            assert!(!before.matches_connection(&route(Some(recreated)), &receipts));
            assert!(!before.matches_connection(&after, &PinReceipts::default()));
        }
    }
}
