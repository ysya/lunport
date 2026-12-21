//! Human-operated loopback Cloud SQL ports shared with the Records editor.
use super::{ApprovalTarget, RouteAttempt, SqlRoutes, SqlService, Target};
use crate::desktop_core::DesktopCore;
use crate::os_auth;
use crate::session::{
    connect::CancelToken,
    database_ports::{ensure_password, Unlockable},
    databases,
};
use std::{
    collections::HashMap,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

pub use crate::session::databases::{DatabaseLive, DatabasePhase, DatabaseStep, DatabaseView};
pub use crate::sync::databases::DatabaseEnvironment;

struct Running {
    generation: u64,
    route: RouteAttempt,
    ended: mpsc::Receiver<()>,
}

#[derive(Default)]
pub(super) struct PortClients {
    closing: bool,
    generation: u64,
    live: HashMap<String, Running>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PortRow {
    pub view: DatabaseView,
    pub library_error: Option<String>,
    pub running_target: Option<String>,
    generation: Option<u64>,
}

#[derive(Clone, Default)]
pub struct PortPanel(Arc<std::sync::atomic::AtomicBool>);
impl PortPanel {
    pub fn is_open(&self) -> bool {
        !self.0.load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn close(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
    pub fn answer(
        &self,
        approval: &super::SqlApprovals,
        prompt: &crate::desktop_core::terminal::Prompt,
        value: Option<String>,
    ) -> Result<(), String> {
        if !self.is_open() {
            let _ = approval.answer(prompt, None);
            return Err("The port panel closed.".into());
        }
        approval.answer(prompt, value)
    }
}

pub struct PortUnlock {
    checked: Unlockable,
    route: RouteAttempt,
    method: os_auth::UnlockMethod,
}

impl PortUnlock {
    pub fn needs_dialog(&self) -> bool {
        matches!(self.method, os_auth::UnlockMethod::Dialog)
    }
}

impl SqlService {
    pub fn port_is_ready(&self, id: &str) -> bool {
        self.ports.live(id).phase == DatabasePhase::Running
    }

    /// Every saved database with what its port is doing here, and each one that still runs here after its record went, as the
    /// Databases page lists them. Nothing is read from the keychain.
    pub fn database_views(&self) -> Result<Vec<DatabaseView>, String> {
        let state = (self.library)()?;
        Ok(databases::views(&state, &self.ports))
    }

    pub fn port_rows(&self) -> Result<Vec<PortRow>, String> {
        let _edit = self.ports.editing();
        let (views, library_error) = match (self.library)() {
            Ok(state) => (databases::views(&state, &self.ports), None),
            Err(error) => {
                let active: Vec<_> = self
                    .ports
                    .unsaved(&|_| false)
                    .into_iter()
                    .map(|(database, live)| DatabaseView {
                        environment: database.environment,
                        database,
                        live,
                        removed: true,
                        changed: false,
                        synced: false,
                        blocked: true,
                    })
                    .collect();
                if active.is_empty() {
                    return Err(error);
                }
                (active, Some(error))
            }
        };
        let mut clients = self.port_clients.lock().unwrap();
        clients
            .live
            .retain(|_, client| matches!(client.ended.try_recv(), Err(mpsc::TryRecvError::Empty)));
        Ok(views
            .into_iter()
            .filter(|v| {
                v.live.phase.busy()
                    || ((v.database.is_cloud_sql() || v.database.rds().is_some())
                        && v.database.local_port.is_some())
            })
            .map(|view| PortRow {
                library_error: library_error.clone(),
                running_target: clients
                    .live
                    .get(&view.database.id)
                    .map(|c| c.route.saved.description()),
                generation: clients.live.get(&view.database.id).map(|c| c.generation),
                view,
            })
            .collect())
    }

    fn check_session(&self, row: &PortRow) -> Result<(), String> {
        let current = self.port_clients.lock().unwrap();
        if current.closing
            || row.generation.is_none()
            || current
                .live
                .get(&row.view.database.id)
                .map(|c| c.generation)
                != row.generation
        {
            return Err("This local port has changed. Review it again.".into());
        }
        Ok(())
    }

    pub fn stop_port(&self, row: &PortRow) -> Result<(), String> {
        let _edit = self.ports.editing();
        self.check_session(row)?;
        self.ports.stop(&row.view.database.id);
        Ok(())
    }

    pub fn review_port_unlock(&self, row: &PortRow) -> Result<PortUnlock, String> {
        let _edit = self.ports.editing();
        self.check_session(row)?;
        let id = &row.view.database.id;
        let state = (self.library)()?;
        databases::startable(&state, id, Some(&row.view.database))?;
        let route = self
            .port_clients
            .lock()
            .unwrap()
            .live
            .get(id)
            .ok_or("The local port stopped.")?
            .route
            .clone();
        route.check(&state)?;
        Ok(PortUnlock {
            route,
            checked: self.ports.unlockable(id)?,
            method: os_auth::unlock_method(),
        })
    }

    pub fn unlock_port(
        &self,
        review: PortUnlock,
        confirmed: bool,
        panel: &PortPanel,
    ) -> Result<(), String> {
        let still_current = || {
            panel.is_open()
                && (self.library)()
                    .and_then(|state| review.route.check(&state))
                    .is_ok()
        };
        if !still_current() {
            return Err("The port or its route changed. Review it again.".into());
        }
        databases::unlock_checked(
            &self.ports,
            &review.checked,
            review.method,
            confirmed,
            |reason| os_auth::confirm(reason).map(|allowed| allowed && still_current()),
        )
        .map(drop)
    }

    pub fn lock_port(&self, row: &PortRow) -> Result<(), String> {
        let _edit = self.ports.editing();
        self.check_session(row)?;
        self.ports.lock(&row.view.database.id);
        Ok(())
    }

    pub fn reconnect_locked_port(&self, row: &PortRow) -> Result<u32, String> {
        let _edit = self.ports.editing();
        self.check_session(row)?;
        Ok(self.ports.reconnect_locked(&row.view.database.id))
    }

    fn shutdown_ports(&self) {
        let clients = {
            let mut state = self.port_clients.lock().unwrap();
            state.closing = true;
            std::mem::take(&mut state.live)
        };
        for id in clients.keys() {
            self.ports.stop(id);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        for client in clients.into_values() {
            let _ = client
                .ended
                .recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

impl DesktopCore {
    pub fn stop_database_ports_on_quit(&self) {
        if let Some(sql) = self.sql.get() {
            sql.shutdown_ports();
        }
    }

    /// How many databases have a local port starting, running or stopping on this device, which quitting ends.
    pub fn active_database_ports(&self) -> usize {
        self.sql.get().map_or(0, |sql| sql.ports.active_count())
    }

    pub fn start_database_port(
        self: &Arc<Self>,
        row: &PortRow,
        routes: SqlRoutes,
        panel: &PortPanel,
    ) -> Result<(), String> {
        let sql = self.sql();
        let _editing = sql.ports.editing();
        if !panel.is_open() || sql.port_clients.lock().unwrap().closing {
            return Err("The workspace or port panel is closing.".into());
        }
        let state = (sql.library)()?;
        let id = &row.view.database.id;
        let db = databases::startable(&state, id, Some(&row.view.database))?;
        if sql.ports.running(id) {
            return Err("The database already has an active port.".into());
        }
        if let Some(target) = db.rds() {
            use crate::session::database_secrets::PasswordState;
            if !target.iam
                && !matches!(
                    sql.secrets.state((sql.logins)(&db).as_ref(), &db),
                    PasswordState::Saved | PasswordState::Remembered
                )
            {
                return Err(
                    "Save or remember the RDS database password before starting the local port."
                        .into(),
                );
            }
        }
        let attempt = RouteAttempt::new(Target::read(&state, id)?);
        let cancel = CancelToken::default();
        *routes.target.lock().unwrap() = Some(ApprovalTarget {
            attempt: attempt.clone(),
            cancel: cancel.clone(),
        });
        let upstream = (routes.factory)(
            &attempt,
            attempt.checked_library(sql.library.clone()),
            sql.secrets.clone(),
            sql.logins.clone(),
            Arc::new(|_, _, _| Box::new(super::PromptOwner(Arc::default()))),
        )?;
        let password = ensure_password(self.keychain().as_ref(), id)?;
        attempt.check(&(sql.library)()?)?;
        let library = sql.library.clone();
        sql.ports.use_library(|| {
            Arc::new(move |id| {
                library().map(|state| {
                    crate::sync::databases::view(&state)
                        .into_iter()
                        .find(|v| v.database.id == id)
                        .map(|v| v.database)
                })
            })
        });
        let mut clients = sql.port_clients.lock().unwrap();
        if clients.closing || !panel.is_open() {
            return Err("The workspace is closing.".into());
        }
        let (hold, ended) = mpsc::channel::<()>();
        sql.ports
            .start_with_upstream(&db, password, cancel, Box::new(hold), None, upstream)?;
        clients.generation += 1;
        let generation = clients.generation;
        clients.live.insert(
            id.clone(),
            Running {
                generation,
                route: attempt,
                ended,
            },
        );
        Ok(())
    }

    /// An AI client's start of `database`'s local port, provided it is still saved as the client read it. `upstream` reaches the
    /// instance with the windows on the way naming the client, and `ended` runs once the port is over or could not start.
    pub(crate) fn start_database_port_for_ai(
        self: &Arc<Self>,
        database: &crate::sync::databases::SavedDatabase,
        ai: crate::session::protocol::AiAsker,
        upstream: Arc<dyn crate::session::database_ports::Upstream>,
        ended: Box<dyn FnOnce() + Send>,
    ) -> Result<(), String> {
        /// Held by the port until it stops.
        struct Hold {
            _port: mpsc::Sender<()>,
            ended: Option<Box<dyn FnOnce() + Send>>,
        }
        impl Drop for Hold {
            fn drop(&mut self) {
                if let Some(ended) = self.ended.take() {
                    ended();
                }
            }
        }
        let (port, port_ended) = mpsc::channel::<()>();
        let hold = Hold {
            _port: port,
            ended: Some(ended),
        };
        let sql = self.sql();
        let _editing = sql.ports.editing();
        if sql.port_clients.lock().unwrap().closing {
            return Err("The workspace is closing.".into());
        }
        let state = (sql.library)()?;
        if !database.is_cloud_sql() {
            return Err("AI clients can only start Cloud SQL ports.".into());
        }
        let id = &database.id;
        let db = databases::startable(&state, id, Some(database))?;
        if sql.ports.running(id) {
            return Err("The database already has an active port.".into());
        }
        let attempt = RouteAttempt::new(Target::read(&state, id)?);
        let password = ensure_password(self.keychain().as_ref(), id)?;
        attempt.check(&(sql.library)()?)?;
        let library = sql.library.clone();
        sql.ports.use_library(|| {
            Arc::new(move |id| {
                library().map(|state| {
                    crate::sync::databases::view(&state)
                        .into_iter()
                        .find(|v| v.database.id == id)
                        .map(|v| v.database)
                })
            })
        });
        let mut clients = sql.port_clients.lock().unwrap();
        if clients.closing {
            return Err("The workspace is closing.".into());
        }
        sql.ports.start_with_upstream(
            &db,
            password,
            CancelToken::default(),
            Box::new(hold),
            Some(ai),
            upstream,
        )?;
        clients.generation += 1;
        let generation = clients.generation;
        clients.live.insert(
            id.clone(),
            Running {
                generation,
                route: attempt,
                ended: port_ended,
            },
        );
        Ok(())
    }

    /// The returned local password goes directly to the requested clipboard destination.
    pub fn copy_database_port_password(self: &Arc<Self>, row: &PortRow) -> Result<String, String> {
        let sql = self.sql();
        let db = &row.view.database;
        databases::port_password(&sql.ports, self.keychain().as_ref(), &db.id, || {
            let state = (sql.library)()?;
            databases::startable(&state, &db.id, Some(db))?;
            Ok(state)
        })
    }

    pub fn rotate_database_port_password(
        self: &Arc<Self>,
        row: &PortRow,
    ) -> Result<String, String> {
        let sql = self.sql();
        let db = &row.view.database;
        databases::rotate_port_password(&sql.ports, self.keychain().as_ref(), &db.id, || {
            let state = (sql.library)()?;
            databases::startable(&state, &db.id, Some(db))?;
            Ok(state)
        })
    }
}

impl PortRow {
    pub fn address(&self) -> Option<u16> {
        self.view.live.port.or(self.view.database.local_port)
    }

    pub fn connection_url(&self, jdbc: bool) -> Result<String, String> {
        let db = &self.view.database;
        let port = self.address().ok_or("This database has no local port.")?;
        let active = if db.is_cloud_sql() && db.account.is_none() {
            let dir = crate::gcp::auth::config_dir(
                &|key| std::env::var(key).ok(),
                dirs::home_dir().as_deref(),
                cfg!(windows),
            );
            crate::gcp::auth::active_account(&dir)
        } else {
            None
        };
        let user = match &db.server {
            Some(server) => server.user.clone(),
            None => crate::session::database_access::iam_user(
                db.account
                    .as_deref()
                    .or(active.as_deref())
                    .unwrap_or("your-google-account"),
            ),
        };
        let mut url = url::Url::parse(&format!("postgresql://127.0.0.1:{port}"))
            .map_err(|e| e.to_string())?;
        url.path_segments_mut()
            .map_err(|_| "Invalid local database URL.")?
            .push(&db.default_database);
        if jdbc {
            url.query_pairs_mut().append_pair("user", &user);
            Ok(format!("jdbc:{url}"))
        } else {
            url.set_username(&user)
                .map_err(|_| "Invalid local database user.")?;
            Ok(url.to_string())
        }
    }
}

#[cfg(test)]
mod tests;
