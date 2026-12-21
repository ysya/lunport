//! A connection test of a PostgreSQL draft as the native editor holds it. It saves nothing and remembers no password.
use super::super::{
    database_routes::DatabaseRoutes,
    sql::DraftRoute,
    terminal::{Approvals, Prompt},
    DesktopCore,
};
use crate::session::{
    auth::Owner,
    connect::CancelToken,
    database_path::HostLink,
    database_secrets::{DatabaseSecrets, LoginsFor},
    database_test::{Tester, LIMIT},
    postgres_tls::TlsState,
    postgres_upstream::Library,
    protocol::AiAsker,
};
use crate::ssh::Session;
use crate::sync::databases::SavedDatabase;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub use crate::session::database_test::ConnectionTest;

/// The name a draft without one is tested under. It is never saved.
const STAND_IN_NAME: &str = "Connection test";
const PASSWORD_MISSING: &str = "Sign-in failed: password missing";

/// A draft as a test takes it: one without a name yet is tested under a stand-in name.
pub fn test_draft(mut draft: SavedDatabase) -> SavedDatabase {
    if draft.name.trim().is_empty() {
        draft.name = STAND_IN_NAME.into();
    }
    draft
}

/// What the editor says of a test that connected.
pub fn test_result_line(test: &ConnectionTest) -> String {
    let tls = match test.tls {
        TlsState::Verified => "TLS · verified",
        TlsState::Unverified => "TLS · not verified",
        TlsState::Plain => "Not encrypted",
    };
    format!(
        "Connected · PostgreSQL {} · {tls} · {} ms",
        test.server_version, test.elapsed_ms
    )
}

/// What the editor says of a test that failed: its sentence, except for a server that asked for a password it was not given.
pub fn test_failure_line(sentence: &str) -> String {
    if sentence == PASSWORD_MISSING {
        "Sign-in failed: The server asks for a password. Choose Remember until quit or Save password, then enter it above.".into()
    } else {
        sentence.to_owned()
    }
}

/// Whether two drafts are tested alike: the name and the environment do not reach the server.
pub fn same_connection(a: &SavedDatabase, b: &SavedDatabase) -> bool {
    a.id == b.id
        && a.server == b.server
        && a.default_database == b.default_database
        && a.network == b.network
        && a.via_host == b.via_host
}

/// Answers the questions of one test's route host, and only while that route stays as the test captured it.
pub struct TestApprovals {
    approvals: Approvals,
    library: Library,
    route: Arc<Mutex<Option<DraftRoute>>>,
    cancel: CancelToken,
}

impl TestApprovals {
    /// The route a waiting question belongs to.
    pub fn target(&self) -> Option<String> {
        self.route
            .lock()
            .unwrap()
            .as_ref()
            .filter(|_| !self.cancel.is_cancelled())
            .map(DraftRoute::description)
    }

    pub fn answer(&self, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        if value.is_some() {
            let bound = self.route.lock().unwrap().clone();
            let current = !self.cancel.is_cancelled()
                && bound.is_some_and(|route| {
                    (self.library)()
                        .and_then(|state| route.check(&state))
                        .is_ok()
                });
            if !current {
                let _ = self.approvals.answer(prompt, None);
                return Err(
                    "The route host changed, or the test ended. Test the connection again.".into(),
                );
            }
        }
        self.approvals.answer(prompt, value)
    }
}

/// Ends the test it was taken from; one that already ended is left alone.
#[derive(Clone)]
pub struct TestCancel(CancelToken);

impl TestCancel {
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

/// Captures the draft's route when the test first goes through it, so an invalid draft is refused before any host is read.
struct CapturedRoute {
    routes: DatabaseRoutes,
    library: Library,
    bound: Arc<Mutex<Option<DraftRoute>>>,
}

impl HostLink for CapturedRoute {
    fn open(
        &self,
        host: &str,
        owner: &dyn Owner,
        cancel: &CancelToken,
        ai: Option<&AiAsker>,
    ) -> Result<Box<dyn Session>, String> {
        let route = DraftRoute::capture(&(self.library)()?, host)?;
        *self.bound.lock().unwrap() = Some(route.clone());
        self.routes.draft_link(route).open(host, owner, cancel, ai)
    }
}

/// One connection test, with the native prompt surface its route host's questions appear on.
pub struct DatabaseTest {
    routes: DatabaseRoutes,
    library: Library,
    secrets: Arc<DatabaseSecrets>,
    logins: LoginsFor,
    route: Arc<Mutex<Option<DraftRoute>>>,
    cancel: CancelToken,
}

impl DatabaseTest {
    pub fn canceller(&self) -> TestCancel {
        TestCancel(self.cancel.clone())
    }

    /// Reaches the server, negotiates TLS, signs in and reads the server version, then closes everything it opened. A typed
    /// `password` is used as it is; without one a saved database is tested with the password this device holds for it.
    pub async fn run(
        self,
        draft: SavedDatabase,
        password: Option<String>,
    ) -> Result<ConnectionTest, String> {
        self.run_with_profile(draft, password, None).await
    }

    pub async fn run_with_profile(
        self,
        draft: SavedDatabase,
        password: Option<String>,
        profile: Option<String>,
    ) -> Result<ConnectionTest, String> {
        let password = password.map(Zeroizing::new);
        let owners = self.routes.clone();
        let tester = Tester::new(
            Arc::new(CapturedRoute {
                routes: self.routes,
                library: self.library.clone(),
                bound: self.route,
            }),
            self.library,
            self.secrets,
            self.logins,
            Arc::new(move |cancel: &CancelToken| owners.host_owner(cancel.clone())),
            LIMIT,
        );
        tester.run_with_profile(draft, password, &self.cancel, profile).await
    }
}

impl DesktopCore {
    /// Prepares one connection test. `notify` hears each question its route host asks, and `None` once none waits.
    pub fn database_test(
        self: &Arc<Self>,
        notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    ) -> (TestApprovals, DatabaseTest) {
        let (approvals, routes) = self.database_interaction(notify);
        let sql = self.sql();
        let route = Arc::default();
        let cancel = CancelToken::default();
        (
            TestApprovals {
                approvals,
                library: sql.library.clone(),
                route: Arc::clone(&route),
                cancel: cancel.clone(),
            },
            DatabaseTest {
                routes,
                library: sql.library.clone(),
                secrets: sql.secrets.clone(),
                logins: sql.logins.clone(),
                route,
                cancel,
            },
        )
    }
}

#[cfg(test)]
#[path = "connection_test_tests.rs"]
mod tests;
