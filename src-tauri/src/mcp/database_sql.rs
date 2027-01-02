//! AI SQL sessions use a short-lived connection: a Cloud SQL TLS stream, or the connection to a PostgreSQL server, directly or through a
//! host. No local database port or port password is exposed.

use super::*;
use crate::session::connect::CancelToken;
use crate::session::database_query::{self, SqlError, SqlMode};
use crate::session::protocol::Unreviewed;
use crate::sync::{databases, record_runtime, records_v3::SyncStateV3};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SqlInput {
    database: String,
    sql: String,
}

fn chosen(state: &SyncStateV3, key: &str) -> Result<databases::SavedDatabase, String> {
    let saved: Vec<_> = databases::view(state).into_iter().filter(|row| super::databases::supported_route(&row.database)).collect();
    if let Some(row) = saved.iter().find(|row| row.database.id == key) {
        return Ok(row.database.clone());
    }
    let mut named = saved.into_iter().filter(|row| row.database.name == key);
    let first = named
        .next()
        .ok_or("No database with this ID or name is saved.")?;
    if named.next().is_some() {
        return Err("Several databases have this name; use its ID.".into());
    }
    Ok(first.database)
}

fn permitted(
    policy: &McpPolicy,
    state: &SyncStateV3,
    db: &databases::SavedDatabase,
) -> Result<(), String> {
    if !super::databases::supported_route(db) {
        return Err("No database with this ID or name is saved.".into());
    }
    if !policy.enabled
        || !policy
            .allowed_databases
            .contains(&permissions::database_key(state, &db.id))
    {
        return Err("This database is not allowed for direct SQL: turn on its Direct SQL grant in Settings → AI access.".into());
    }
    if let Some(host) = db.route_host() {
        permissions::ensure_record(policy, state, host)?;
    }
    Ok(())
}

fn current_database<H: super::host::Host>(host: &H, original: &databases::SavedDatabase) -> Result<(), String> {
    let policy = host.runtime().policy.lock().unwrap().clone();
    let core = host.sync().core.lock().unwrap();
    let records = record_runtime::active_state(&core).map_err(|e| e.to_string())?;
    let saved = chosen(records, &original.id)?;
    if &saved != original {
        return Err("The database changed while this request was open. Try again.".into());
    }
    permitted(&policy, records, &saved)
}

struct ActiveSql<'a> {
    runtime: &'a McpRuntime,
    id: String,
}
impl Drop for ActiveSql<'_> {
    fn drop(&mut self) {
        self.runtime.sql_active.lock().unwrap().remove(&self.id);
    }
}

pub(super) fn run<H: super::host::Host>(
    host: &H,
    records: &SyncStateV3,
    policy: &McpPolicy,
    params: &Value,
    context: RequestContext,
    cancel: &CancelToken,
    mode: SqlMode,
) -> Result<Value, String> {
    let input: SqlInput = serde_json::from_value(params.clone())
        .map_err(|_| "Provide database and one SQL statement only.".to_string())?;
    let db = chosen(records, &input.database)?;
    permitted(policy, records, &db)?;
    supported(&db)?;
    database_query::validate_sql(&input.sql).map_err(|e| e.to_string())?;
    let runtime = host.runtime();
    let at_ms = unix_ms();
    let needs_approval = mode == SqlMode::Write || policy.approval_mode == ApprovalMode::Ask;
    let mut review = if needs_approval {
        None
    } else {
        Some(McpReview::AutoLog)
    };
    let mut decision = None;
    let request = McpPendingRequest {
        id: context.id.clone(),
        alias: db.name.clone(),
        database_id: Some(db.id.clone()),
        host_id: db.route_host().map(str::to_owned),
        command: input.sql.clone(),
        client_info: context.client_info.clone(),
        requested_by: context.requested_by.clone(),
        requester_id: context.requester_id.clone(),
        requested_at_ms: at_ms,
        host_proposal: Some(McpHostProposal {
            kind: if mode == SqlMode::Write {
                "execute_database"
            } else {
                "query_database"
            }
            .into(),
            settings: approval_rows(records, &db),
        }),
        ..Default::default()
    };
    let run_result = (|| {
        if needs_approval {
            let answer = runtime.wait_approval(&request, cancel, APPROVAL_TIMEOUT, || host.announce(&request));
            review = activity::review_of(answer);
            decision = Some(answer);
            match answer {
                ApprovalDecision::Allow => {}
                ApprovalDecision::Deny | ApprovalDecision::AllowWithAccess => {
                    return Err(SqlError::Rejected("The request was denied.".into()))
                }
                ApprovalDecision::TimedOut => {
                    return Err(SqlError::Rejected("The approval request timed out.".into()))
                }
                ApprovalDecision::Cancel => {
                    return Err(SqlError::Rejected("The request was canceled.".into()))
                }
            }
        }
        current_database(host, &db).map_err(SqlError::Rejected)?;
        if cancel.is_cancelled() {
            return Err(SqlError::Rejected("The request was canceled.".into()));
        }
        if mode == SqlMode::Write
            && db.environment == databases::DatabaseEnvironment::Prod
            && crate::os_auth::unlock_method() == crate::os_auth::UnlockMethod::System
        {
            if !crate::os_auth::confirm(&format!(
                "execute SQL on the production database {}",
                db.name
            ))
            .map_err(SqlError::Failed)?
            {
                return Err(SqlError::Rejected(
                    "System authorization was denied.".into(),
                ));
            }
            current_database(host, &db).map_err(SqlError::Rejected)?;
        }
        runtime.sql_active.lock().unwrap().insert(
            context.id.clone(),
            (
                db.id.clone(),
                db.route_host().map(str::to_owned),
                cancel.clone(),
            ),
        );
        let _active = ActiveSql {
            runtime,
            id: context.id.clone(),
        };
        current_database(host, &db).map_err(SqlError::Rejected)?;
        let ai = records::ai_asker(
            &context,
            (policy.approval_mode == ApprovalMode::AutoLog && mode == SqlMode::Read).then_some(Unreviewed::DatabaseQuery),
        );
        host.run_sql(db.clone(), input.sql.clone(), mode, ai, cancel.clone(), &|| current_database(host, &db))
    })();
    let mut audit = activity_entry(records, &db, context, input.sql, policy.approval_mode, at_ms, review);
    record_outcome(&mut audit, mode, &run_result, decision, cancel.is_cancelled());
    let audit_error = runtime.record_deployment(audit);
    run_result
        .map(|result| {
            let mut value = serde_json::to_value(result).expect("SQL result serializes");
            if let Some(error) = audit_error {
                value["audit_error"] = json!(error);
            }
            value
        })
        .map_err(|error| error.to_string())
}

/// What a database of a kind AI SQL cannot run on yet is refused with, before any window.
const NOT_YET: &str = "Lunport cannot open this kind of database yet.";

/// Refuses a database of a kind Lunport cannot run AI SQL on yet (MySQL, SQLite), before the person is asked to approve anything.
fn supported(db: &databases::SavedDatabase) -> Result<(), String> {
    match db.kind() {
        databases::DatabaseKind::CloudSql | databases::DatabaseKind::Postgres => Ok(()),
        databases::DatabaseKind::Mysql | databases::DatabaseKind::Sqlite => Err(NOT_YET.into()),
    }
}

/// The alias of the host `db` is reached through, as the library shows it; `None` for a database reached directly or a host the
/// library no longer holds.
fn route_alias(records: &SyncStateV3, db: &databases::SavedDatabase) -> Option<String> {
    let id = db.route_host()?;
    crate::sync::record_repository::get_host(records, id).ok().map(|host| host.effective_payload.alias)
}

/// The rows the approval window shows for a statement on `db`: its saved id and environment, and where it is. A Cloud SQL instance is
/// named by its connection name and reached on its public IP or through a host by id; a server by its address, the database and user
/// it signs in to and its TLS mode, and the host it is reached through, when there is one, by alias and id as the create and update
/// windows name it.
fn approval_rows(records: &SyncStateV3, db: &databases::SavedDatabase) -> Vec<(String, String)> {
    let id = ("Saved database ID".to_string(), db.id.clone());
    let environment = ("Environment".to_string(), format!("{:?}", db.environment));
    match (db.kind(), &db.server) {
        (databases::DatabaseKind::CloudSql, _) => vec![
            id,
            ("Instance".into(), db.connection_name()),
            ("PostgreSQL database".into(), db.default_database.clone()),
            environment,
            (
                "Route".into(),
                db.route_host()
                    .map(|id| format!("Host {id}"))
                    .unwrap_or_else(|| "Public IP".into()),
            ),
        ],
        (_, Some(server)) => {
            let mut rows = vec![
                id,
                ("Server".into(), super::databases::server_address(server)),
                ("Database".into(), db.default_database.clone()),
                ("User".into(), server.user.clone()),
                ("Encryption".into(), tls_words(server.tls).into()),
                environment,
            ];
            if db.route_host().is_some() {
                rows.push(("Route".into(), super::databases::route_row(records, db)));
            }
            rows
        }
        // A kind `supported` refuses before any window.
        (_, None) => vec![id, environment],
    }
}

/// A server's TLS mode as the approval window words it.
fn tls_words(tls: databases::TlsMode) -> &'static str {
    match tls {
        databases::TlsMode::Disable => "Off",
        databases::TlsMode::Prefer => "Prefer",
        databases::TlsMode::Require => "Require",
        databases::TlsMode::VerifyCa => "Verify CA",
        databases::TlsMode::VerifyFull => "Verify full",
    }
}

/// The activity entry of a statement on `db`, before its outcome: the SQL, the review, the database by its saved name and the host it
/// is reached through. It holds no result row and no password.
fn activity_entry(
    records: &SyncStateV3,
    db: &databases::SavedDatabase,
    context: RequestContext,
    sql: String,
    approval_mode: ApprovalMode,
    at_ms: u64,
    review: Option<McpReview>,
) -> McpAuditEntry {
    McpAuditEntry {
        id: context.id,
        client: "mcp".into(),
        database: Some(db.name.clone()),
        host_id: db.route_host().map(str::to_owned),
        alias: route_alias(records, db).unwrap_or_default(),
        command: sql,
        mode: approval_mode,
        requested_by: context.requested_by,
        requester_id: context.requester_id,
        client_info: context.client_info,
        at_ms,
        completed_at_ms: unix_ms(),
        review,
        ..Default::default()
    }
}

/// Records how the statement turned out on `audit`: the outcome and the row count, or why it stopped.
fn record_outcome(
    audit: &mut McpAuditEntry,
    mode: SqlMode,
    run_result: &Result<database_query::SqlResult, SqlError>,
    decision: Option<ApprovalDecision>,
    cancelled: bool,
) {
    match run_result {
        Ok(result) => {
            audit.outcome = if mode == SqlMode::Write {
                "database_executed"
            } else {
                "database_queried"
            }
            .into();
            audit.rows_affected = result.affected_rows;
            if mode == SqlMode::Read {
                audit.rows_returned = Some(result.rows.len() as u64);
            }
        }
        Err(error) => {
            audit.outcome = match error {
                SqlError::Uncertain(_) => "database_write_uncertain",
                _ if mode == SqlMode::Write => "database_not_executed",
                _ => "database_not_queried",
            }
            .into();
            audit.stop = Some(activity::stop_for(&error.to_string(), decision, None, cancelled));
        }
    }
}

pub(super) fn tool_definitions() -> Vec<Value> {
    let input = json!({"type":"object","properties":{"database":{"type":"string","description":"Saved database ID or exact unambiguous name."},"sql":{"type":"string","maxLength":16384,"description":"One PostgreSQL statement; SQL text appears in local review and audit."}},"required":["database","sql"],"additionalProperties":false});
    vec![
        json!({"name":"query_database","title":"Query a database","description":"Run one SQL statement on a short-lived connection to a saved database. On Cloud SQL the server locks the session read-only; on a PostgreSQL server it runs in a read-only transaction, which stops the statement's own writes but not everything a statement can do (such as a function that opens its own connection), so that server's database user should be one that can only read. Ask mode requires local approval; Auto-log records it without per-query approval. Results are limited to 100 rows and 256 KiB. Never opens or uses the local database port.","inputSchema":input.clone(),"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":true}}),
        json!({"name":"execute_database","title":"Write to a database","description":"Run one SQL statement on a short-lived connection to a saved database. Always requires local approval, including Auto-log; production additionally requests system authorization where available. If the reply is lost, the outcome is uncertain and the write is never retried automatically.","inputSchema":input,"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true}}),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::databases::{DatabaseEngine, DatabaseEnvironment, DatabaseNetwork};

    fn state() -> SyncStateV3 {
        serde_json::from_value(json!({"version":4,"device_id":"dddddddddddddddddddddddddddddddd","device_name":"fixture","relay_url":"http://127.0.0.1","local":{}})).unwrap()
    }
    fn database() -> databases::SavedDatabase {
        databases::SavedDatabase {
            id: "00000000000000b1".into(),
            name: "orders".into(),
            engine: DatabaseEngine::Postgres,
            project: "acme-dev-654321".into(),
            region: "asia-east1".into(),
            instance: "orders-pg".into(),
            environment: DatabaseEnvironment::Dev,
            network: DatabaseNetwork::Public,
            via_host: None,
            profile: None,
            account: Some("frank@example.com".into()),
            default_database: "postgres".into(),
            pam: None,
            local_port: None,
            server: None,
            file: None,
        }
    }

    /// A library with the host `web-1`, saved as an AI client saves one: the library and the host's id.
    fn library_with_web_1() -> (crate::sync::testkit::TestDevice, SyncStateV3, String) {
        let d = crate::sync::testkit::TestDevice::new("database-sql", &crate::sync::testkit::TestClock::new());
        let record_runtime::StartupProbe::Records { mut state, .. } = record_runtime::probe_startup(&d.env().state_path, "database-sql") else {
            panic!("fresh records")
        };
        state.relay_url = crate::sync::testkit::RELAY_URL.into();
        record_runtime::activate_probe(&mut d.runtime.core.lock().unwrap(), record_runtime::StartupProbe::Records { state, fresh: false })
            .unwrap();
        let runtime = McpRuntime::default();
        *runtime.policy.lock().unwrap() = McpPolicy { enabled: true, ..Default::default() };
        let input = json!({"alias": "web-1", "hostname": "web-1.example.com", "user": "deploy"});
        let value = management::create(&d.env(), &runtime, &input, RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow)
            .unwrap();
        let id = value["host"]["id"].as_str().unwrap().to_string();
        let records = record_runtime::snapshot(&d.env()).unwrap().0;
        (d, records, id)
    }

    /// The PostgreSQL server `orders` on `db.example.com`, signed in to as `app`, reached through the host `via` or directly.
    fn server_database(via: Option<&str>, tls: databases::TlsMode) -> databases::SavedDatabase {
        databases::SavedDatabase {
            project: String::new(),
            region: String::new(),
            instance: String::new(),
            network: if via.is_some() { DatabaseNetwork::Private } else { DatabaseNetwork::Public },
            via_host: via.map(str::to_owned),
            account: None,
            default_database: "orders".into(),
            server: Some(databases::ServerTarget {
                host: "db.example.com".into(),
                port: 5432,
                user: "app".into(),
                tls,
                ca_pem: None,
                options: None,
                rds: None,
            }),
            ..database()
        }
    }

    fn rows(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(label, value)| (label.to_string(), value.to_string())).collect()
    }

    #[test]
    fn approval_rows_for_a_postgres_source() {
        let (_device, records, web_1) = library_with_web_1();
        assert_eq!(
            approval_rows(&records, &server_database(Some(&web_1), databases::TlsMode::VerifyFull)),
            rows(&[
                ("Saved database ID", "00000000000000b1"),
                ("Server", "db.example.com:5432"),
                ("Database", "orders"),
                ("User", "app"),
                ("Encryption", "Verify full"),
                ("Environment", "Dev"),
                ("Route", &format!("Through web-1 ({web_1})")),
            ])
        );
        // An IPv6 literal is written in brackets.
        let mut ipv6 = server_database(Some(&web_1), databases::TlsMode::VerifyFull);
        ipv6.server.as_mut().unwrap().host = "2001:db8::1".into();
        assert_eq!(approval_rows(&records, &ipv6)[1], ("Server".to_string(), "[2001:db8::1]:5432".to_string()));
        // A server reached directly has no route row.
        for (tls, words) in [
            (databases::TlsMode::Disable, "Off"),
            (databases::TlsMode::Prefer, "Prefer"),
            (databases::TlsMode::Require, "Require"),
            (databases::TlsMode::VerifyCa, "Verify CA"),
        ] {
            assert_eq!(
                approval_rows(&records, &server_database(None, tls)),
                rows(&[
                    ("Saved database ID", "00000000000000b1"),
                    ("Server", "db.example.com:5432"),
                    ("Database", "orders"),
                    ("User", "app"),
                    ("Encryption", words),
                    ("Environment", "Dev"),
                ])
            );
        }
        // Cloud SQL's rows stay as they were.
        assert_eq!(
            approval_rows(&records, &database()),
            rows(&[
                ("Saved database ID", "00000000000000b1"),
                ("Instance", "acme-dev-654321:asia-east1:orders-pg"),
                ("PostgreSQL database", "postgres"),
                ("Environment", "Dev"),
                ("Route", "Public IP"),
            ])
        );
    }

    #[test]
    fn the_query_tool_says_what_a_read_only_transaction_stops() {
        let tools = tool_definitions();
        let query = tools.iter().find(|tool| tool["name"] == "query_database").unwrap();
        let description = query["description"].as_str().unwrap();
        assert!(
            description.contains("on a PostgreSQL server it runs in a read-only transaction, which stops the statement's own writes but not everything a statement can do (such as a function that opens its own connection), so that server's database user should be one that can only read."),
            "{description}"
        );
        assert!(!description.contains("privileged"), "{description}");
    }

    #[test]
    fn an_unsupported_kind_is_refused_before_any_window() {
        let mysql = databases::SavedDatabase { engine: DatabaseEngine::Mysql, ..server_database(None, databases::TlsMode::Require) };
        let sqlite = databases::SavedDatabase {
            engine: DatabaseEngine::Sqlite,
            server: None,
            file: Some(databases::FileTarget { path: "/data/orders.db".into() }),
            ..server_database(None, databases::TlsMode::Require)
        };
        for db in [&mysql, &sqlite] {
            assert_eq!(supported(db), Err("Lunport cannot open this kind of database yet.".to_string()));
        }
        assert_eq!(supported(&database()), Ok(()));
        assert_eq!(supported(&server_database(None, databases::TlsMode::Require)), Ok(()));
        // Nothing in the window of such a record reads as a Cloud SQL instance.
        let (_device, records, _) = library_with_web_1();
        let shown = approval_rows(&records, &sqlite);
        assert!(shown.iter().all(|(label, value)| label != "Instance" && value != "::"), "{shown:?}");
    }

    #[test]
    fn activity_entry_names_a_postgres_source() {
        let (_device, records, web_1) = library_with_web_1();
        let db = server_database(Some(&web_1), databases::TlsMode::Require);
        let context = RequestContext { id: "request-1".into(), requested_by: vec!["Claude".into()], ..Default::default() };
        let sql = "SELECT secret FROM vault";
        let mut entry = activity_entry(&records, &db, context, sql.into(), ApprovalMode::AutoLog, 1_000, Some(McpReview::AutoLog));
        let result = Ok(database_query::SqlResult {
            columns: vec!["secret".into()],
            column_types: vec!["text".into()],
            rows: vec![vec![Some("row-value-hunter2".into())], vec![None]],
            truncated: false,
            affected_rows: None,
        });
        record_outcome(&mut entry, SqlMode::Read, &result, None, false);
        assert_eq!(entry.command, sql);
        assert_eq!(entry.review, Some(McpReview::AutoLog));
        assert_eq!(entry.outcome, "database_queried");
        assert_eq!(entry.rows_returned, Some(2));
        assert_eq!(entry.database.as_deref(), Some("orders"));
        assert_eq!(entry.host_id.as_deref(), Some(web_1.as_str()));
        assert_eq!(entry.alias, "web-1");
        let text = serde_json::to_string(&entry).unwrap();
        assert!(!text.contains("row-value-hunter2"), "no result row: {text}");
        assert!(!text.contains("hunter2"), "no password: {text}");
        assert!(!text.contains("acme-dev-654321"), "a server is named by its saved name, not a Cloud SQL connection name: {text}");

        // A lost commit is recorded as an uncertain write.
        let mut entry = activity_entry(&records, &db, RequestContext::default(), "UPDATE items SET checked = true".into(), ApprovalMode::Ask, 1_000, Some(McpReview::Approved));
        let lost = Err(SqlError::Uncertain("The database did not answer the commit before the timeout.".into()));
        record_outcome(&mut entry, SqlMode::Write, &lost, Some(ApprovalDecision::Allow), false);
        assert_eq!(entry.outcome, "database_write_uncertain");
        assert_eq!(entry.rows_affected, None);
    }

    #[test]
    fn a_sql_grant_cannot_authorize_an_aws_profile_or_an_unapproved_route_host() {
        let (_device, state, web) = library_with_web_1();
        let direct = databases::tests::rds("00000000000000b1");
        let mut policy = McpPolicy { enabled: true, ..Default::default() };
        policy.allowed_databases.insert(permissions::database_key(&state, &direct.id));
        assert!(permitted(&policy, &state, &direct).is_ok());
        let through = databases::SavedDatabase {
            network: DatabaseNetwork::Private,
            via_host: Some(web.clone()),
            ..direct.clone()
        };
        assert!(permitted(&policy, &state, &through).is_err());
        policy.allowed_hosts.insert(web);
        assert!(permitted(&policy, &state, &through).is_ok());
        for (mut db, iam, forwarded) in [
            (through, true, false),
            (direct.clone(), true, false),
            (direct.clone(), false, true),
            (direct, true, true),
        ] {
            let target = db.server.as_mut().unwrap().rds.as_mut().unwrap();
            target.iam = iam;
            target.ssm_instance = forwarded.then(|| "i-0123456789abcdef0".into());
            let saved = databases::set(&state, &db.id, None, Some(db.clone()), 1).unwrap();
            assert!(permitted(&policy, &saved, &db).is_err());
            assert!(chosen(&saved, &db.id).is_err());
            assert!(chosen(&saved, &db.name).is_err());
        }
    }

    #[test]
    fn sql_requires_explicit_database_grant_and_route_host_grant() {
        let state = state();
        let db = database();
        let mut policy = McpPolicy {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            permitted(&policy, &state, &db).unwrap_err(),
            "This database is not allowed for direct SQL: turn on its Direct SQL grant in Settings → AI access."
        );
        policy
            .allowed_databases
            .insert(permissions::database_key(&state, &db.id));
        assert!(permitted(&policy, &state, &db).is_ok());
        assert_eq!(
            permissions::active_databases(&policy, &state),
            vec![db.id.clone()]
        );
        let mut another_library = state.clone();
        another_library.device_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into();
        assert!(permitted(&policy, &another_library, &db).is_err());
        assert!(permissions::active_databases(&policy, &another_library).is_empty());
        let routed = databases::SavedDatabase {
            network: DatabaseNetwork::Private,
            via_host: Some("00000000000000c1".into()),
            ..db
        };
        assert!(permitted(&policy, &state, &routed).is_err());
        policy.enabled = false;
        assert!(permitted(&policy, &state, &database()).is_err());
    }
}
