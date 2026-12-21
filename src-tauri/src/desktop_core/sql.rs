//! Interactive PostgreSQL and Cloud SQL consoles owned by the native workspace.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use zeroize::Zeroizing;

use super::terminal::{Approvals, Prompt};
use super::DesktopCore;
use crate::error::AppError;
use crate::session::auth::{label, Owner, Reply};
use crate::session::connect::CancelToken;
use crate::session::database_console::{
    console_mode, install_console, ConsoleOpen, Consoles, OpeningGuard,
};
use crate::session::database_console_schema::read_schema;
use crate::session::database_library_logins::{LibraryLogins, UnreadLibrary};
use crate::session::database_path::HostLink;
use crate::session::database_ports::Upstream;
use crate::session::database_secrets::{DatabaseSecrets, LoginsFor, OwnedKeychainLogins};
use crate::session::postgres_upstream::{Library, MakeOwner, PostgresUpstream};
use crate::session::protocol::{AiAsker, QuestionKind};
use crate::ssh::Session;
use crate::sync::central::passwords;
use crate::sync::databases::{self, DatabaseKind, SavedDatabase};
use crate::sync::env::SyncEnv;

pub use crate::session::database_console::{
    ConsoleColumn, ConsoleOpened, ConsoleRun, ReadOnlyMode, Truncation,
};
pub use crate::session::database_console_schema::{
    ColumnNode, ExportFormat, RelationKind, RelationNode, SchemaNode, SchemaTree,
};

/// Read at most one page when a person selects a relation from the PostgreSQL catalog.
pub fn table_preview_sql(schema: &str, relation: &str) -> String {
    use crate::session::database_console::PAGE_ROWS;
    let quote = |identifier: &str| format!("\"{}\"", identifier.replace('"', "\"\""));
    format!("SELECT * FROM {}.{} LIMIT {PAGE_ROWS};", quote(schema), quote(relation))
}

/// Identifies the connection and retained rows selected before the destination dialog opened.
pub struct SqlExport {
    id: String,
    session: Weak<crate::session::database_console::ConsoleSession>,
    result: u32,
    format: ExportFormat,
}
pub use crate::session::postgres_tls::TlsState;

#[derive(Debug)]
pub enum SqlOpen {
    Opened(ConsoleOpened),
    PasswordRequired { message: String },
    LockUnsupported { message: String },
}

/// Only an outstanding challenge for this exact saved target accepts a retry.
pub enum SqlRequest {
    Connect,
    Password(String),
    WithoutLock,
}

pub mod grants;
pub mod ports;
mod target;
pub(super) use target::{DraftRoute, RouteAttempt};
use target::Target;

enum Challenge {
    Password(Target),
    Lock(Target, String),
}

type RouteFactory = dyn Fn(
        &RouteAttempt,
        Library,
        Arc<DatabaseSecrets>,
        LoginsFor,
        MakeOwner,
    ) -> Result<Arc<dyn Upstream>, String>
    + Send
    + Sync;

#[derive(Clone)]
struct ApprovalTarget {
    attempt: RouteAttempt,
    cancel: CancelToken,
}

pub struct SqlApprovals {
    approvals: Approvals,
    library: Library,
    active: Arc<Mutex<Option<ApprovalTarget>>>,
}

impl SqlApprovals {
    pub fn target(&self) -> Option<String> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .filter(|scope| !scope.cancel.is_cancelled())
            .map(|scope| scope.attempt.saved.description())
    }

    pub fn answer(&self, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        if value.is_some() {
            let bound = self.active.lock().unwrap().clone();
            let current = bound.is_some_and(|bound| {
                !bound.cancel.is_cancelled()
                    && (self.library)()
                        .and_then(|state| bound.attempt.check(&state))
                        .is_ok()
            });
            if !current {
                let _ = self.approvals.answer(prompt, None);
                return Err("The database or its route changed, or the console closed. Reconnect to review the target.".into());
            }
        }
        self.approvals.answer(prompt, value)
    }
}

/// One native prompt surface for one open attempt.
pub struct SqlRoutes {
    factory: Arc<RouteFactory>,
    target: Arc<Mutex<Option<ApprovalTarget>>>,
    /// The way grant requests reach the person, through the same windows as the routes' other questions.
    grants: Option<super::database_routes::DatabaseRoutes>,
}

impl SqlRoutes {
    fn new(factory: Arc<RouteFactory>) -> Self {
        Self {
            factory,
            target: Arc::default(),
            grants: None,
        }
    }
}

impl DesktopCore {
    pub fn sql_routes(
        self: &Arc<Self>,
        notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    ) -> (SqlApprovals, SqlRoutes) {
        let (approvals, factory) = self.database_interaction(notify);
        let grants = factory.clone();
        let mut routes =
            SqlRoutes::new(Arc::new(move |attempt, library, secrets, logins, owner| {
                factory.upstream(attempt, library, secrets, logins, owner)
            }));
        routes.grants = Some(grants);
        (
            SqlApprovals {
                approvals,
                library: self.sql().library.clone(),
                active: routes.target.clone(),
            },
            routes,
        )
    }
}

const HOST_ROUTE: &str = "This database connection requires an interactive SSH route.";
struct DirectOnly;

impl HostLink for DirectOnly {
    fn open(
        &self,
        _: &str,
        _: &dyn Owner,
        _: &CancelToken,
        _: Option<&AiAsker>,
    ) -> Result<Box<dyn Session>, String> {
        Err(HOST_ROUTE.into())
    }
}

#[derive(Default)]
struct PasswordPrompt {
    answer: Mutex<Option<Zeroizing<String>>>,
    requested: Mutex<Option<String>>,
}

struct PromptOwner(Arc<PasswordPrompt>);

impl Owner for PromptOwner {
    fn ask(&self, kind: QuestionKind, text: &str, _: bool, _: Option<Instant>) -> Reply {
        if matches!(kind, QuestionKind::Password) {
            if let Some(password) = self.0.answer.lock().unwrap().take() {
                return Reply::Answer(password);
            }
            *self.0.requested.lock().unwrap() = Some(label(text));
        }
        Reply::Gone
    }

    fn host_key_notice(&self, _: &str) {}
    fn banner(&self, _: &str) {}
}

pub struct SqlService {
    consoles: Consoles,
    pub(super) ports: crate::session::database_ports::DatabasePorts,
    port_clients: Mutex<ports::PortClients>,
    pub(super) secrets: Arc<DatabaseSecrets>,
    pub(super) library: Library,
    pub(super) logins: LoginsFor,
    // Bind an answer to the record the person was shown, including its TLS policy.
    prompts: Mutex<HashMap<String, Challenge>>,
}

impl SqlService {
    fn new(library: Library, logins: LoginsFor) -> Self {
        Self {
            consoles: Consoles::default(),
            ports: Default::default(),
            port_clients: Default::default(),
            secrets: Arc::default(),
            library,
            logins,
            prompts: Mutex::default(),
        }
    }

    pub async fn open(
        &self,
        id: String,
        database_id: String,
        password: Option<String>,
    ) -> Result<SqlOpen, String> {
        let request = password
            .map(SqlRequest::Password)
            .unwrap_or(SqlRequest::Connect);
        self.open_inner(id, database_id, request, None).await
    }

    pub async fn open_with_routes(
        &self,
        id: String,
        database_id: String,
        request: SqlRequest,
        routes: SqlRoutes,
    ) -> Result<SqlOpen, String> {
        self.open_inner(id, database_id, request, Some(routes))
            .await
    }

    async fn open_inner(
        &self,
        id: String,
        database_id: String,
        request: SqlRequest,
        routes: Option<SqlRoutes>,
    ) -> Result<SqlOpen, String> {
        let without_lock = matches!(request, SqlRequest::WithoutLock);
        let password = match request {
            SqlRequest::Password(text) => Some(Zeroizing::new(text)),
            _ => None,
        };
        let (previous, ticket, cancel) = {
            let mut prompts = self.prompts.lock().unwrap();
            let (ticket, cancel) = self.consoles.begin(&id)?;
            (prompts.remove(&id), ticket, cancel)
        };
        let guard = OpeningGuard {
            consoles: &self.consoles,
            id: &id,
            ticket,
        };
        let (library, logins, secrets) = (
            self.library.clone(),
            self.logins.clone(),
            self.secrets.clone(),
        );
        let preparing = cancel.clone();
        let (target, upstream, prepared, prompt, mode, expected_user) =
            tokio::task::spawn_blocking(move || {
                let target = Target::read(&library()?, &database_id)?;
                let db = &target.db;
                let expected_user = match (previous, without_lock, password.is_some()) {
                    (Some(Challenge::Lock(expected, user)), true, false) if expected == target => {
                        Some(user)
                    }
                    (Some(Challenge::Password(expected)), false, true) if expected == target => None,
                    (_, false, false) => None,
                    (_, true, _) => {
                        return Err(
                            "The lock confirmation has changed. Open the database again.".into(),
                        )
                    }
                    _ => {
                        return Err(
                            "The password prompt has changed. Open the database again.".into()
                        )
                    }
                };
                let mode = console_mode(
                    &db,
                    if without_lock {
                        ReadOnlyMode::NotLocked
                    } else {
                        ReadOnlyMode::Locked
                    },
                )?;
                let prompt = Arc::new(PasswordPrompt {
                    answer: Mutex::new(password),
                    ..Default::default()
                });
                let owner = prompt.clone();
                let owner: MakeOwner =
                    Arc::new(move |_, _, _| Box::new(PromptOwner(owner.clone())));
                let attempt = RouteAttempt::new(target.clone());
                let upstream: Arc<dyn Upstream> = match routes {
                    Some(routes) => {
                        *routes.target.lock().unwrap() = Some(ApprovalTarget { attempt: attempt.clone(), cancel: preparing.clone() });
                        (routes.factory)(&attempt, attempt.checked_library(library.clone()), secrets, logins, owner)?
                    },
                    None if db.kind() == DatabaseKind::Postgres && db.route_host().is_none() => {
                        Arc::new(PostgresUpstream::new(
                            Arc::new(DirectOnly),
                            library.clone(),
                            secrets,
                            logins,
                            owner,
                        ).with_rds(attempt.saved.rds.clone()))
                    }
                    None => return Err("This database requires an interactive route.".into()),
                };
                let prepared = upstream.prepare(db, &preparing);
                let live = library().and_then(|state| attempt.check(&state));
                let Some(live) = live.ok().filter(|_| !preparing.is_cancelled()) else {
                    upstream.release(&db.id);
                    return Err("The database or its route changed, or the console closed. Open the database again.".to_string());
                };
                Ok::<_, String>((live, upstream, prepared, prompt, mode, expected_user))
            })
            .await
            .map_err(|e| e.to_string())??;
        let db = &target.db;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => {
                upstream.release(&db.id);
                let mut prompts = self.prompts.lock().unwrap();
                let request = prompt.requested.lock().unwrap().take();
                if let Some(request) = request.filter(|_| !cancel.is_cancelled()) {
                    let message = format!(
                        "{request} · Database {}{}",
                        label(&db.default_database),
                        target.route_label()
                    );
                    prompts.insert(id.clone(), Challenge::Password(target));
                    // The prompt keeps its opening slot until the answer, reconnect or close.
                    std::mem::forget(guard);
                    return Ok(SqlOpen::PasswordRequired { message });
                }
                return Err(reason.sentence().to_string());
            }
        };
        if expected_user
            .as_ref()
            .is_some_and(|expected| *expected != prepared.user)
        {
            upstream.release(&db.id);
            return Err("The database account changed. Open the database again.".into());
        }
        let user = prepared.user.clone();
        let (opened, _) =
            install_console(&guard, &cancel, upstream, db.clone(), prepared, mode).await?;
        match opened {
            ConsoleOpen::Opened(opened) => Ok(SqlOpen::Opened(opened)),
            ConsoleOpen::LockUnsupported { message } => {
                let mut prompts = self.prompts.lock().unwrap();
                if cancel.is_cancelled() || mode != ReadOnlyMode::Locked {
                    return Err("This console was closed or its lock confirmation expired.".into());
                }
                let message = format!(
                    "{} · IAM user {}. {message}",
                    target.description(),
                    label(&user)
                );
                prompts.insert(id.clone(), Challenge::Lock(target, user));
                std::mem::forget(guard);
                Ok(SqlOpen::LockUnsupported { message })
            }
        }
    }

    /// Subscribe to the current connection, so a reconnect cannot change which session is observed.
    pub fn ended(
        &self,
        id: &str,
    ) -> Result<futures_util::future::BoxFuture<'static, String>, String> {
        Ok(self.consoles.get(id)?.connection.ended())
    }

    pub async fn run(&self, id: &str, sql: &str) -> Result<ConsoleRun, String> {
        self.run_for_document(id, sql, true, None).await
    }

    /// Execute one human console statement, retaining earlier results of the same batch.
    pub async fn run_for_document(
        &self,
        id: &str,
        sql: &str,
        fresh: bool,
        document: Option<&str>,
    ) -> Result<ConsoleRun, String> {
        self.consoles
            .get(id)?
            .connection
            .run_for_document(sql, fresh, document)
            .await
    }

    /// Release a closed document's results without closing the shared console connection.
    pub fn discard_document(&self, id: &str, document: &str) {
        if let Ok(session) = self.consoles.get(id) {
            session.connection.discard_document(Some(document));
        }
    }

    pub async fn schema(&self, id: &str) -> Result<SchemaTree, String> {
        read_schema(&self.consoles.get(id)?.connection).await
    }

    pub fn page(
        &self,
        id: &str,
        result_id: u32,
        offset: u32,
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        self.consoles.get(id)?.connection.page(result_id, offset)
    }

    pub fn prepare_export(
        &self,
        id: &str,
        result: u32,
        format: ExportFormat,
    ) -> Result<SqlExport, String> {
        Ok(SqlExport {
            id: id.to_owned(),
            session: Arc::downgrade(&self.consoles.get(id)?),
            result,
            format,
        })
    }

    pub fn export(&self, export: SqlExport, path: &std::path::Path) -> Result<(), String> {
        let session = self.consoles.get(&export.id)?;
        if !Weak::ptr_eq(&export.session, &Arc::downgrade(&session)) {
            return Err("The database connection changed before export.".into());
        }
        session
            .connection
            .export(export.result, export.format, path)
    }

    pub async fn cancel(&self, id: &str) -> Result<(), String> {
        self.consoles.get(id)?.connection.cancel().await
    }

    pub fn close(&self, id: &str) {
        let mut prompts = self.prompts.lock().unwrap();
        prompts.remove(id);
        self.consoles.close(id);
    }
}

impl Drop for SqlService {
    fn drop(&mut self) {
        self.consoles.close_all();
    }
}

fn live(core: &Weak<DesktopCore>) -> Result<Arc<DesktopCore>, AppError> {
    core.upgrade()
        .ok_or_else(|| AppError::Other("The native workspace has closed.".into()))
}

impl DesktopCore {
    pub fn sql(self: &Arc<Self>) -> &SqlService {
        self.sql.get_or_init(|| {
            let core = Arc::downgrade(self);
            let lookup = core.clone();
            let library: Library = Arc::new(move || {
                live(&lookup)
                    .and_then(|c| c.with_env(crate::sync::record_runtime::snapshot))
                    .map(|(state, _)| state)
                    .map_err(|e| e.to_string())
            });
            let current = library.clone();
            SqlService::new(
                library,
                Arc::new(move |db| {
                    let Ok(state) = current() else {
                        return Box::new(UnreadLibrary);
                    };
                    let Ok(owning) = live(&core) else {
                        return Box::new(UnreadLibrary);
                    };
                    if databases::library_database(&state, &db.id).is_none() {
                        return Box::new(OwnedKeychainLogins(owning.keychain()));
                    }
                    let (read, background, change) = (core.clone(), core.clone(), core.clone());
                    Box::new(LibraryLogins::new(
                        Box::new(move |id| {
                            live(&read)?.with_env(|env| passwords::read_database(env, id))
                        }),
                        Box::new(move |id| {
                            live(&background)?.with_env(|env| {
                                let keychain =
                                    crate::sync::central::credentials::Background(env.keychain);
                                let safe = SyncEnv {
                                    keychain: &keychain,
                                    ssh_dir: env.ssh_dir.clone(),
                                    state_path: env.state_path.clone(),
                                    home: env.home.clone(),
                                    ..*env
                                };
                                passwords::read_database(&safe, id)
                            })
                        }),
                        Box::new(move |id, value| {
                            live(&change)?
                                .with_env(|env| passwords::change_database(env, id, value))
                        }),
                        owning.keychain(),
                    ))
                }),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::databases::tests::{postgres, saved_on_this_device, state};
    use crate::sync::databases::TlsMode;
    use crate::sync::testkit::MemKeychain;
    use std::time::Duration;

    const ID: &str = "00000000000000d1";

    fn fixture(port: u16) -> (SqlService, Arc<Mutex<SavedDatabase>>) {
        let mut db = postgres(ID);
        db.default_database = "postgres".into();
        let target = db.server.as_mut().unwrap();
        target.host = "127.0.0.1".into();
        target.port = port;
        target.tls = TlsMode::Disable;
        let current = Arc::new(Mutex::new(db));
        let lookup = current.clone();
        let keys = Arc::new(MemKeychain::default());
        (
            SqlService::new(
                Arc::new(move || Ok(saved_on_this_device(&state(), &lookup.lock().unwrap()))),
                Arc::new(move |_| Box::new(OwnedKeychainLogins(keys.clone()))),
            ),
            current,
        )
    }

    #[test]
    fn table_preview_quotes_each_catalog_identifier_and_limits_rows() {
        assert_eq!(
            table_preview_sql("Sales Ops", r#"order."items"#),
            r#"SELECT * FROM "Sales Ops"."order.""items" LIMIT 200;"#
        );
    }

    #[test]
    fn password_prompts_keep_target_text_on_one_line() {
        let prompt = Arc::new(PasswordPrompt::default());
        let owner = PromptOwner(prompt.clone());
        owner.ask(
            QuestionKind::Password,
            "app\non\torders\u{202e}",
            false,
            None,
        );
        assert_eq!(
            prompt.requested.lock().unwrap().as_deref(),
            Some("app?on?orders?")
        );
    }

    #[tokio::test]
    async fn password_answers_require_the_same_open_record() {
        let (sql, db) = fixture(5432);
        assert!(matches!(
            sql.open("tab".into(), ID.into(), None).await.unwrap(),
            SqlOpen::PasswordRequired { message } if message == "Password for app on Orders (127.0.0.1:5432) · Database postgres"
        ));
        db.lock().unwrap().server.as_mut().unwrap().port = 5433;
        assert!(sql
            .open("tab".into(), ID.into(), Some(String::new()))
            .await
            .unwrap_err()
            .contains("prompt has changed"));
        assert!(matches!(
            sql.open("tab".into(), ID.into(), None).await.unwrap(),
            SqlOpen::PasswordRequired { message } if message.contains("127.0.0.1:5433")
        ));
        sql.close("tab");
        assert!(sql
            .open("tab".into(), ID.into(), Some(String::new()))
            .await
            .unwrap_err()
            .contains("prompt has changed"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires initdb, postgres, pg_isready and pg_ctl on PATH"]
    async fn disposable_postgres_console() {
        let cluster = crate::desktop_core::postgres_test_cluster::Cluster::start().await;
        let port = cluster.port;
        let password = cluster.password.clone();
        let (service, _) = fixture(port);
        let sql = Arc::new(service);
        assert!(matches!(
            sql.open("tab".into(), ID.into(), None).await.unwrap(),
            SqlOpen::PasswordRequired { .. }
        ));
        let refused = sql
            .open("tab".into(), ID.into(), Some("invalid".into()))
            .await
            .unwrap_err();
        assert!(refused.contains("Wrong password"));
        assert!(matches!(
            sql.open("tab".into(), ID.into(), None).await.unwrap(),
            SqlOpen::PasswordRequired { .. }
        ));
        assert!(matches!(
            sql.open("tab".into(), ID.into(), Some(password))
                .await
                .unwrap(),
            SqlOpen::Opened(ConsoleOpened {
                read_only: ReadOnlyMode::Transaction,
                ..
            })
        ));
        assert!(matches!(
            sql.run("tab", &table_preview_sql("pg_catalog", "pg_type")).await.unwrap(),
            ConsoleRun::Rows { row_count: 200, .. }
        ));
        let ConsoleRun::Rows {
            row_count,
            result_id,
            first_page,
            ..
        } = sql
            .run(
                "tab",
                "select i, null::text as missing from generate_series(1, 205) as i",
            )
            .await
            .unwrap()
        else {
            panic!("expected rows")
        };
        assert_eq!(row_count, 205);
        assert_eq!(first_page.len(), 200);
        assert_eq!(
            sql.page("tab", result_id, 200).unwrap()[0],
            vec![Some("201".into()), None]
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("result");
        for format in [ExportFormat::Csv, ExportFormat::Json] {
            let export = sql.prepare_export("tab", result_id, format).unwrap();
            sql.export(export, &path).unwrap();
            let saved = std::fs::read_to_string(&path).unwrap();
            match format {
                ExportFormat::Csv => {
                    assert_eq!(saved.lines().count(), 206);
                    assert!(saved.starts_with("i,missing\r\n1,\r\n"));
                    assert!(saved.ends_with("205,\r\n"));
                }
                ExportFormat::Json => {
                    let rows: Vec<serde_json::Value> = serde_json::from_str(&saved).unwrap();
                    assert_eq!(rows.len(), 205);
                    assert_eq!(rows[204], serde_json::json!({"i": "205", "missing": null}));
                }
            }
        }
        let stale = sql
            .prepare_export("tab", result_id, ExportFormat::Csv)
            .unwrap();
        assert!(
            matches!(sql.run("tab", "create table writes_are_refused (n int)").await.unwrap(), ConsoleRun::Failed { sqlstate: Some(code), .. } if code == "25006")
        );
        assert!(matches!(
            sql.run("tab", "select generate_series(1, 10001)")
                .await
                .unwrap(),
            ConsoleRun::Rows {
                row_count: 10000,
                truncated: Some(Truncation::Rows),
                ..
            }
        ));
        let dest = directory.path().join("existing");
        std::fs::write(&dest, "original").unwrap();
        assert!(sql.export(stale, &dest).is_err());
        let disconnected = sql
            .prepare_export("tab", result_id, ExportFormat::Csv)
            .unwrap();
        let reconnected = sql
            .prepare_export("tab", result_id, ExportFormat::Json)
            .unwrap();
        sql.schema("tab").await.unwrap();
        let slow = sql.clone();
        let query = tokio::spawn(async move { slow.run("tab", "select pg_sleep(10)").await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !query.is_finished() {
                let _ = sql.cancel("tab").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            query.await.unwrap().unwrap(),
            ConsoleRun::Canceled { .. }
        ));
        assert!(matches!(
            sql.run_for_document("tab", "select 1 as name$tag$; select 2", true, Some("editor"))
                .await
                .unwrap(),
            ConsoleRun::Failed { sqlstate: Some(code), .. } if code == "42601"
        ));
        let batch_row = |answer| match answer {
            ConsoleRun::Rows { result_id, .. } => result_id,
            _ => panic!("expected a retained batch result"),
        };
        let first = batch_row(
            sql.run_for_document("tab", "select 1", true, Some("editor"))
                .await
                .unwrap(),
        );
        let second = batch_row(
            sql.run_for_document("tab", "select 2", false, Some("editor"))
                .await
                .unwrap(),
        );
        let preview = batch_row(
            sql.run_for_document("tab", "select 3", true, Some("preview"))
                .await
                .unwrap(),
        );
        assert_eq!(sql.page("tab", first, 0).unwrap()[0][0].as_deref(), Some("1"));
        assert_eq!(sql.page("tab", second, 0).unwrap()[0][0].as_deref(), Some("2"));
        sql.run_for_document("tab", "select 4", true, Some("editor"))
            .await
            .unwrap();
        assert!(sql.page("tab", first, 0).is_err());
        assert!(sql.page("tab", second, 0).is_err());
        assert!(sql.page("tab", preview, 0).is_ok());
        let ended = sql.ended("tab").unwrap();
        sql.close("tab");
        assert!(!ended.await.is_empty());
        assert!(sql.schema("tab").await.is_err());
        assert!(sql.export(disconnected, &dest).is_err());
        assert!(matches!(
            sql.open("tab".into(), ID.into(), None).await.unwrap(),
            SqlOpen::Opened(_)
        ));
        assert!(matches!(
            sql.run("tab", "select 1").await.unwrap(),
            ConsoleRun::Rows { .. }
        ));
        assert!(sql
            .export(reconnected, &dest)
            .unwrap_err()
            .contains("connection changed"));
        assert_eq!(std::fs::read_to_string(dest).unwrap(), "original");
        sql.close("tab");
    }
}

#[cfg(test)]
mod routed_tests;
