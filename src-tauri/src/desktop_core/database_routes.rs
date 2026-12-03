//! Human-initiated routes for one native SQL console. An installed console does
//! not keep its Records owner alive through its SSH link or grant-memory writer.
use super::{
    terminal::{Approvals, Interaction, Prompt},
    DesktopCore,
};
use crate::{
    gcp::cloudsql::RestSqlAdmin,
    session::{
        auth::Owner,
        connect::CancelToken,
        database_path::{open_on, HostLink},
        database_ports::Upstream,
        database_secrets::{DatabaseSecrets, LoginsFor},
        database_upstream::{remember_grant, CloudSqlUpstream},
        postgres_upstream::{by_kind, Library, MakeOwner, PostgresUpstream},
        protocol::AiAsker,
    },
    ssh::Session,
};
use std::sync::{Arc, Weak};

#[derive(Clone)]
pub(crate) struct DatabaseRoutes {
    core: Weak<DesktopCore>,
    interaction: Interaction,
}

impl DesktopCore {
    pub(crate) fn database_interaction(
        self: &Arc<Self>,
        notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    ) -> (Approvals, DatabaseRoutes) {
        let (approvals, interaction) = Interaction::new("database", notify);
        (
            approvals,
            DatabaseRoutes {
                core: Arc::downgrade(self),
                interaction,
            },
        )
    }
}

struct BoundHost {
    attempt: super::sql::RouteAttempt,
    routes: DatabaseRoutes,
}

impl HostLink for BoundHost {
    fn open(
        &self,
        host: &str,
        owner: &dyn Owner,
        cancel: &CancelToken,
        ai: Option<&AiAsker>,
    ) -> Result<Box<dyn Session>, String> {
        if ai.is_some() {
            return Err("A native database console requires a human connection.".into());
        }
        let Some(host_id) = self.attempt.saved.db.route_host() else {
            return Err("This database connection has no SSH route.".into());
        };
        if host != host_id {
            return Err("The database route changed. Reconnect to review the saved host.".into());
        }
        let core = self.routes.core.upgrade().ok_or("The library closed.")?;
        let attempt = self.attempt.clone();
        let guard = Arc::new(move |state: &crate::sync::records_v3::SyncStateV3| {
            attempt
                .check(state)
                .map(drop)
                .map_err(crate::session::directory::DirectoryError::Failed)
        });
        let pins = self.attempt.pins.clone();
        let confirmed =
            Arc::new(move |host: &crate::ssh::HostId, receipt| pins.record(host, receipt));
        let broker = core.human_broker(&self.routes.interaction, Some((guard, confirmed)));
        open_on(&broker.connector(), host, owner, cancel, None)
    }
}

/// The route host of a draft under test, opened only while its captured hops stay as they were.
struct DraftHost {
    route: super::sql::DraftRoute,
    routes: DatabaseRoutes,
}

impl HostLink for DraftHost {
    fn open(
        &self,
        host: &str,
        owner: &dyn Owner,
        cancel: &CancelToken,
        ai: Option<&AiAsker>,
    ) -> Result<Box<dyn Session>, String> {
        if ai.is_some() {
            return Err("A connection test requires a human connection.".into());
        }
        if host != self.route.host() {
            return Err("The route host changed. Test the connection again.".into());
        }
        let core = self.routes.core.upgrade().ok_or("The library closed.")?;
        let route = self.route.clone();
        let guard = Arc::new(move |state: &crate::sync::records_v3::SyncStateV3| {
            route
                .check(state)
                .map_err(crate::session::directory::DirectoryError::Failed)
        });
        let pins = self.route.pins.clone();
        let confirmed =
            Arc::new(move |host: &crate::ssh::HostId, receipt| pins.record(host, receipt));
        let broker = core.human_broker(&self.routes.interaction, Some((guard, confirmed)));
        open_on(&broker.connector(), host, owner, cancel, None)
    }
}

impl DatabaseRoutes {
    /// The way to the route host of a draft under test.
    pub(super) fn draft_link(&self, route: super::sql::DraftRoute) -> Arc<dyn HostLink> {
        Arc::new(DraftHost {
            route,
            routes: self.clone(),
        })
    }

    /// The owner that puts a route host's login questions to the person.
    pub(super) fn host_owner(&self, cancel: CancelToken) -> Box<dyn Owner + Send> {
        Box::new(self.interaction.owner(cancel))
    }

    pub(crate) fn upstream(
        &self,
        attempt: &super::sql::RouteAttempt,
        library: Library,
        secrets: Arc<DatabaseSecrets>,
        logins: LoginsFor,
        database_owner: MakeOwner,
    ) -> Result<Arc<dyn Upstream>, String> {
        let core = self.core.upgrade().ok_or("The library closed.")?;
        let db = &attempt.saved.db;
        let link: Arc<dyn HostLink> = Arc::new(BoundHost {
            routes: self.clone(),
            attempt: attempt.clone(),
        });
        let cloud_library = library.clone();
        let cloud_link = link.clone();
        let cloud_owner = self.interaction.clone();
        let host_owner = self.interaction.clone();
        let remember = self.core.clone();
        by_kind(
            db,
            || {
                let services = core.terminal_services();
                Arc::new(CloudSqlUpstream::new(
                    services.gcp.clone(),
                    Arc::new(RestSqlAdmin::new(services.gcp.tokens())),
                    services.grants.clone(),
                    Arc::new(move |cancel, _| Box::new(cloud_owner.owner(cancel.clone()))),
                    cloud_library,
                    Arc::new(move |name, justification, seconds| {
                        if let Some(core) = remember.upgrade() {
                            let _ = core
                                .with_env(|env| remember_grant(env, name, justification, seconds));
                        }
                    }),
                    cloud_link,
                ))
            },
            || {
                Arc::new(PostgresUpstream::new(
                    link,
                    library,
                    secrets,
                    logins,
                    Arc::new(move |cancel, ai, database| {
                        if database.is_some() {
                            database_owner(cancel, ai, database)
                        } else {
                            Box::new(host_owner.owner(cancel.clone()))
                        }
                    }),
                ))
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{auth::Reply, protocol::QuestionKind};
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn simultaneous_database_questions_accept_only_their_own_tabs_answers() {
        let open = || {
            let (send, receive) = mpsc::channel();
            let (approvals, interaction) = Interaction::new(
                "database",
                Arc::new(move |prompt| {
                    if let Some(prompt) = prompt {
                        let _ = send.send(prompt);
                    }
                }),
            );
            let task = thread::spawn(move || {
                interaction.owner(CancelToken::default()).ask(
                    QuestionKind::Password,
                    "Database password",
                    false,
                    Some(Instant::now() + Duration::from_secs(10)),
                )
            });
            let prompt = receive.recv_timeout(Duration::from_secs(5)).unwrap();
            (approvals, prompt, task)
        };
        let (first, first_prompt, first_task) = open();
        let (second, second_prompt, second_task) = open();
        assert!(first.answer(&second_prompt, None).is_err());
        assert!(second.answer(&first_prompt, None).is_err());
        first.answer(&first_prompt, None).unwrap();
        second
            .answer(&second_prompt, Some("fixture".into()))
            .unwrap();
        assert!(matches!(first_task.join().unwrap(), Reply::Cancelled));
        assert!(
            matches!(second_task.join().unwrap(), Reply::Answer(value) if value.as_str() == "fixture")
        );
    }
}
