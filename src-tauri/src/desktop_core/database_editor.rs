//! Foreground database edits and sign-in credentials for the Records owner.
use super::DesktopCore;
use crate::error::AppError;
use crate::session::{database_secrets::checked_password, databases::delete_database};
use crate::sync::{
    databases,
    record::{record_key, RecordKind},
    record_commands, record_repository as repo, record_runtime,
    records_v3::SyncStateV3,
    transports,
};
use std::{cell::RefCell, sync::Arc};
use zeroize::Zeroizing;

pub use crate::session::database_secrets::PasswordState;
pub use crate::sync::databases::{
    DatabaseEngine, DatabaseEnvironment, DatabaseKind, DatabaseNetwork, FileTarget, RdsTarget,
    SavedDatabase, ServerTarget, TlsMode,
};
pub use crate::sync::transports::PamCheck;

mod assist;
mod connection_test;
pub use assist::{
    addresses, instance_problem, is_project_id, read_connection_url, version_name, ConnectionUrl,
    InstanceSummary, ProjectInstances,
};
pub use connection_test::{
    same_connection, test_draft, test_failure_line, test_result_line, ConnectionTest, DatabaseTest,
    TestApprovals, TestCancel,
};

const CHANGED: &str = "This database changed. Reopen its editor to review the saved settings.";

#[derive(Clone)]
pub struct EditableDatabase {
    pub database: SavedDatabase,
    pub synced: bool,
    revision: repo::RecordRevision,
}

impl EditableDatabase {
    fn read(state: &SyncStateV3, id: &str) -> Result<Self, AppError> {
        let synced = transports::central_library(state);
        let key = record_key(RecordKind::Meta, &databases::wire_id(id));
        let row = if synced {
            state.account.as_ref().and_then(|a| a.records.get(&key))
        } else {
            state.local.databases.get(&key)
        }
        .ok_or_else(|| AppError::Other(CHANGED.into()))?;
        let database =
            databases::decode(&row.record).ok_or_else(|| AppError::Other(CHANGED.into()))?;
        Ok(Self {
            database,
            synced,
            revision: repo::revision(&row.record),
        })
    }

    fn check(&self, state: &SyncStateV3) -> Result<(), AppError> {
        let current = Self::read(state, &self.database.id)?;
        if self.synced != current.synced
            || self.revision != current.revision
            || self.database != current.database
        {
            return Err(AppError::Other(CHANGED.into()));
        }
        if self.synced && crate::sync::records_v3::account_writes_blocked(state) {
            return Err(AppError::Other(transports::refusal(
                repo::RepositoryError::ReadOnlyAccount,
            )));
        }
        Ok(())
    }
}

/// Old records may contain pasted connection strings in free-form fields.
pub fn sensitive_field(text: &str) -> bool {
    text.contains("://")
        || text
            .split_once('@')
            .is_some_and(|(userinfo, _)| userinfo.contains(':'))
        || text.contains("PRIVATE KEY-----")
        || crate::native_workspace::databases::has_connection_parameters(text)
}

pub enum LoginChange {
    Keep,
    Replace(DatabasePassword),
    Forget,
}

pub struct DatabasePassword {
    value: Zeroizing<String>,
    persist: bool,
}

impl LoginChange {
    pub fn replace(value: String, persist: bool) -> Result<Self, String> {
        let value = checked_password(Zeroizing::new(value))?;
        if value.is_empty() {
            return Err("Enter a new password.".into());
        }
        Ok(Self::Replace(DatabasePassword { value, persist }))
    }
}

pub fn new_database(kind: DatabaseKind) -> SavedDatabase {
    let server = matches!(kind, DatabaseKind::Postgres | DatabaseKind::Mysql);
    let pg = matches!(kind, DatabaseKind::Postgres | DatabaseKind::CloudSql);
    SavedDatabase {
        id: String::new(),
        name: String::new(),
        project: String::new(),
        region: String::new(),
        instance: String::new(),
        environment: DatabaseEnvironment::Dev,
        network: DatabaseNetwork::Public,
        engine: match kind {
            DatabaseKind::Mysql => DatabaseEngine::Mysql,
            DatabaseKind::Sqlite => DatabaseEngine::Sqlite,
            _ => DatabaseEngine::Postgres,
        },
        via_host: None,
        profile: None,
        account: None,
        default_database: if pg { "postgres".into() } else { String::new() },
        pam: None,
        local_port: None,
        server: server.then(|| ServerTarget {
            rds: None,
            host: String::new(),
            port: if pg { 5432 } else { 3306 },
            user: String::new(),
            tls: TlsMode::Prefer,
            ca_pem: None,
            options: None,
        }),
        file: (kind == DatabaseKind::Sqlite).then(|| FileTarget {
            path: String::new(),
        }),
    }
}

impl DesktopCore {
    pub fn open_database_editor(
        self: &Arc<Self>,
        id: &str,
    ) -> Result<(EditableDatabase, PasswordState), String> {
        self.with_edit_env(|env| {
            let state = record_runtime::snapshot(env)?.0;
            let edit = EditableDatabase::read(&state, id)?;
            edit.check(&state)?;
            let sql = self.sql();
            let status = if edit.database.server.is_some()
                && !edit.database.rds().is_some_and(|rds| rds.iam)
            {
                sql.secrets
                    .state((sql.logins)(&edit.database).as_ref(), &edit.database)
            } else {
                PasswordState::None
            };
            Ok((edit, status))
        })
        .map_err(|e| e.to_string())
    }

    pub fn save_database(
        self: &Arc<Self>,
        original: Option<&EditableDatabase>,
        mut database: SavedDatabase,
    ) -> Result<EditableDatabase, String> {
        if let Some(original) = original {
            if original.database.id != database.id || original.database.kind() != database.kind() {
                return Err("A saved database keeps its identity and type.".into());
            }
        } else if database.id.is_empty() {
            database.id = record_commands::new_host_id()
                .map_err(|_| "Could not create a database identity.")?;
        } else {
            return Err("A new database must be assigned a new identity.".into());
        }
        self.sql().ports.edit(&database.id, || {
            self.with_edit_env(|env| {
                if let Some(original) = original.filter(|o| o.database == database) {
                    original.check(&record_runtime::snapshot(env)?.0)?;
                    return Ok(original.clone());
                }
                let saved = RefCell::new(None);
                record_commands::edit_records(env, |state, now| {
                    if let Some(original) = original {
                        original.check(state)?;
                    }
                    let expected = original.map(|r| &r.database);
                    if let Some(host) = database.route_host() {
                        if expected.and_then(SavedDatabase::route_host) != Some(host) {
                            repo::get_host(state, host).map_err(|_| {
                                AppError::Other(
                                    "The selected route host is no longer available.".into(),
                                )
                            })?;
                        }
                    }
                    let next =
                        databases::set(state, &database.id, expected, Some(database.clone()), now)
                            .map_err(|e| AppError::Other(transports::refusal(e)))?;
                    *saved.borrow_mut() = Some(EditableDatabase::read(&next, &database.id)?);
                    Ok(next)
                })?;
                saved
                    .into_inner()
                    .ok_or_else(|| AppError::Other("Could not read the saved database.".into()))
            })
            .map_err(|e| e.to_string())
        })
    }

    pub fn change_database_login(
        self: &Arc<Self>,
        original: &EditableDatabase,
        change: LoginChange,
    ) -> Result<(), String> {
        let sql = self.sql();
        if matches!(change, LoginChange::Keep) {
            return Ok(());
        }
        let _edit = sql.ports.editing();
        self.with_edit_env(|env| {
            original.check(&record_runtime::snapshot(env)?.0)?;
            let db = &original.database;
            if db.server.is_none() {
                return Err(AppError::Other(
                    "Only a database server has a sign-in password.".into(),
                ));
            }
            let logins = (sql.logins)(db);
            match change {
                LoginChange::Keep => Ok(()),
                LoginChange::Replace(_) if db.rds().is_some_and(|rds| rds.iam) => {
                    Err("IAM authentication does not use a saved database password.".into())
                }
                LoginChange::Replace(password) => {
                    sql.secrets
                        .store(logins.as_ref(), db, password.value, password.persist)
                }
                LoginChange::Forget => sql.secrets.forget(logins.as_ref(), &db.id, true),
            }
            .map_err(AppError::Other)
        })
        .map_err(|e| e.to_string())
    }

    pub fn remove_database(self: &Arc<Self>, original: &EditableDatabase) -> Result<(), String> {
        let sql = self.sql();
        let db = &original.database;
        delete_database(
            &sql.ports,
            self.credentials.as_ref(),
            &sql.secrets,
            &db.id,
            || {
                self.with_edit_env(|env| {
                    record_commands::edit_records(env, |state, now| {
                        original.check(state)?;
                        databases::set(state, &db.id, Some(db), None, now)
                            .map_err(|e| AppError::Other(transports::refusal(e)))
                    })
                    .map(|_| ())
                })
                .map_err(|e| e.to_string())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::testkit::MemKeychain;

    fn server() -> SavedDatabase {
        let mut db = new_database(DatabaseKind::Postgres);
        db.name = "Orders".into();
        let target = db.server.as_mut().unwrap();
        target.host = "web-1".into();
        target.user = "frank".into();
        target.options = Some("-c search_path=orders".into());
        db
    }

    #[test]
    fn database_edit_keeps_unseen_values_and_rejects_stale_revision_even_after_revert() {
        let root = tempfile::tempdir().unwrap();
        let core = super::super::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
            .unwrap();
        let original = core.save_database(None, server()).unwrap();
        let mut draft = original.database.clone();
        draft.name = "Warehouse".into();
        let updated = core.save_database(Some(&original), draft).unwrap();
        assert_eq!(updated.database.server, original.database.server);
        let restored = core
            .save_database(Some(&updated), original.database.clone())
            .unwrap();
        assert!(core
            .save_database(Some(&original), original.database.clone())
            .is_err());
        assert!(core.remove_database(&original).is_err());
        assert!(core
            .change_database_login(&original, LoginChange::Forget)
            .is_err());
        assert!(core.remove_database(&restored).is_ok());
        assert!(core.snapshot().unwrap().databases.is_empty());
    }

    #[test]
    fn database_password_is_shared_with_sql_and_stays_bound_to_its_target() {
        let root = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemKeychain::default());
        let core = super::super::tests::open_fixture(root.path(), keys.clone()).unwrap();
        let original = core.save_database(None, server()).unwrap();
        let id = original.database.id.clone();
        let set = |persist| LoginChange::replace("fixture value".into(), persist).unwrap();
        core.change_database_login(&original, set(false)).unwrap();
        assert_eq!(
            core.open_database_editor(&id).unwrap().1,
            PasswordState::Remembered
        );
        core.change_database_login(&original, set(true)).unwrap();
        core.change_database_login(&original, LoginChange::Keep)
            .unwrap();
        assert_eq!(
            core.open_database_editor(&id).unwrap().1,
            PasswordState::Saved
        );
        assert!(!std::fs::read_to_string(&core.state_path)
            .unwrap()
            .contains("fixture value"));
        let mut draft = original.database.clone();
        draft.server.as_mut().unwrap().user = "ops".into();
        let changed = core.save_database(Some(&original), draft).unwrap();
        assert_eq!(
            core.open_database_editor(&id).unwrap().1,
            PasswordState::Stale
        );
        core.change_database_login(&changed, LoginChange::Forget)
            .unwrap();
        assert_eq!(
            core.open_database_editor(&id).unwrap().1,
            PasswordState::None
        );
        core.change_database_login(&changed, set(true)).unwrap();
        core.remove_database(&changed).unwrap();
        assert!(keys
            .entry(&crate::session::database_secrets::login_account(&id))
            .is_none());
    }

    #[test]
    fn database_types_and_route_choices_use_the_saved_library() {
        let root = tempfile::tempdir().unwrap();
        let core = super::super::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
            .unwrap();
        core.create_host(&super::super::HostDraft {
            alias: "web-1".into(),
            hostname: "web-1".into(),
            user: "frank".into(),
            port: 22,
        })
        .unwrap();
        let host = core.snapshot().unwrap().hosts[0].id.clone();
        for kind in [
            DatabaseKind::CloudSql,
            DatabaseKind::Postgres,
            DatabaseKind::Mysql,
            DatabaseKind::Sqlite,
        ] {
            let mut db = new_database(kind);
            db.name = "Orders".into();
            if let Some(server) = &mut db.server {
                server.host = "web-1".into();
                server.user = "frank".into();
            }
            if let Some(file) = &mut db.file {
                file.path = "/data/orders.sqlite".into();
            } else {
                db.via_host = Some("00000000000000d1".into());
                db.network = DatabaseNetwork::Private;
                assert!(core.save_database(None, db.clone()).is_err());
                db.via_host = Some(host.clone());
            }
            if db.is_cloud_sql() {
                db.project = "acme-dev-654321".into();
                db.region = "asia-east1".into();
                db.instance = "orders".into();
                db.account = Some("frank@example.com".into());
                db.local_port = Some(6543);
            }
            let saved = core.save_database(None, db).unwrap();
            assert_eq!(saved.database.kind(), kind);
            assert_eq!(
                core.open_database_editor(&saved.database.id)
                    .unwrap()
                    .0
                    .database,
                saved.database
            );
            core.remove_database(&saved).unwrap();
        }
    }
}
