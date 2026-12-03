//! A short-lived PostgreSQL client for an AI client's SQL: on Lunport's Cloud SQL TLS stream, whose session Cloud SQL locks read-only for
//! a read, or on the connection to a PostgreSQL server, where each statement runs in a transaction of its own (`run_in_transaction`). It
//! never uses the local application port or its password.

use futures_util::TryStreamExt;
use serde::Serialize;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tauri::AppHandle;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::error::{Severity, SqlState};
use tokio_postgres::{Client, Config, NoTls, SimpleQueryMessage};
use zeroize::Zeroizing;

use super::connect::CancelToken;
use super::database_console::{is_transaction_command, wrong_password_sentence};
use super::database_ports::{BoxStream, Upstream};
use super::postgres_upstream::upstream_for;
use super::protocol::AiAsker;
use crate::sync::databases::{DatabaseKind, SavedDatabase};

const MAX_SQL_BYTES: usize = 16 * 1024;
const MAX_ROWS: usize = 100;
const MAX_RESULT_BYTES: usize = 256 * 1024;
const MAX_INBOUND_BYTES: usize = 512 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 30_000;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(35);
/// What a transaction command is refused with on a database whose statements each run in a transaction of their own.
const TRANSACTION_COMMANDS: &str = "Transaction commands are not available here: each statement runs in its own transaction.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SqlMode {
    Read,
    Write,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SqlError {
    #[error("{0}")]
    Rejected(String),
    #[error("{0}")]
    Failed(String),
    /// The whole sentence of a write whose outcome is uncertain (`SqlError::uncertain` for the common one).
    #[error("{0}")]
    Uncertain(String),
}

impl SqlError {
    /// A write whose outcome is uncertain because the connection ended, or the request stopped, before the database answered, for
    /// `reason`.
    fn uncertain(reason: &str) -> SqlError {
        SqlError::Uncertain(format!(
            "The write outcome is uncertain because the database connection ended before it answered. Check the database before retrying. {reason}"
        ))
    }
}

/// Bound decoded PostgreSQL traffic before the client can buffer a large result row.
struct InboundCap {
    inner: BoxStream,
    remaining: usize,
    /// What the read limit's sentence names the database as (`source_name`).
    source: &'static str,
    /// Set once the limit stopped a read.
    exceeded: Arc<AtomicBool>,
}
impl InboundCap {
    fn new(inner: BoxStream, source: &'static str) -> Self {
        Self {
            inner,
            remaining: MAX_INBOUND_BYTES,
            source,
            exceeded: Arc::default(),
        }
    }
    /// The sentence a person reads when the limit stopped the connection.
    fn sentence(source: &str) -> String {
        format!("{source} response exceeds the 512 KiB read limit.")
    }
}
impl AsyncRead for InboundCap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.remaining == 0 {
            self.exceeded.store(true, Ordering::SeqCst);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Other,
                InboundCap::sentence(self.source),
            )));
        }
        let mut scratch = [0u8; 8192];
        let limit = output.remaining().min(self.remaining).min(scratch.len());
        let mut read = ReadBuf::new(&mut scratch[..limit]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let bytes = read.filled().len();
                output.put_slice(read.filled());
                self.remaining -= bytes;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl AsyncWrite for InboundCap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Runs one AI statement on `database` through the upstream its kind is reached through: a private Cloud SQL TLS stream with the existing
/// IAM, PAM and Host route machinery, or the connection to a PostgreSQL server, directly or through a host.
pub(crate) async fn run_direct(
    app: AppHandle,
    database: SavedDatabase,
    sql: String,
    mode: SqlMode,
    ai: AiAsker,
    cancel: CancelToken,
    recheck: impl Fn() -> Result<(), String>,
) -> Result<SqlResult, SqlError> {
    refuse_early(&database, &sql)?;
    if cancel.is_cancelled() {
        return Err(SqlError::Rejected("Request canceled.".into()));
    }
    let broker = super::databases::started_broker(&app).map_err(SqlError::Failed)?;
    let upstream = upstream_for(&app, &broker, &database).map_err(SqlError::Failed)?;
    run_with_upstream(upstream, database, sql, mode, ai, cancel, recheck).await
}

/// What a statement is refused with before anything is got ready for it: one that is not a single valid statement, and on a database
/// whose statements each run in a transaction of their own, a transaction command, which would end or change that transaction.
fn refuse_early(database: &SavedDatabase, sql: &str) -> Result<(), SqlError> {
    valid_sql(sql)?;
    if database.kind() != DatabaseKind::CloudSql && is_transaction_command(sql) {
        return Err(SqlError::Rejected(TRANSACTION_COMMANDS.into()));
    }
    Ok(())
}

/// What a sentence names the database as: Cloud SQL, or any other database as the database.
fn source_name(database: &SavedDatabase) -> &'static str {
    match database.kind() {
        DatabaseKind::CloudSql => "Cloud SQL",
        _ => "The database",
    }
}

/// Lets go of what an upstream kept for a database when it is dropped: the session to the host a server is reached through closes
/// however the request ends.
struct ReleaseOnDrop {
    upstream: Arc<dyn Upstream>,
    db_id: String,
}
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.upstream.release(&self.db_id);
    }
}

/// `run_direct` on `upstream`. A Cloud SQL upstream is made for this request alone and simply dropped; any other is released after the
/// statement, on every path, so that a route through a host closes its session.
pub(crate) async fn run_with_upstream(
    upstream: Arc<dyn Upstream>,
    database: SavedDatabase,
    sql: String,
    mode: SqlMode,
    ai: AiAsker,
    cancel: CancelToken,
    recheck: impl Fn() -> Result<(), String>,
) -> Result<SqlResult, SqlError> {
    refuse_early(&database, &sql)?;
    let cloud_sql = database.kind() == DatabaseKind::CloudSql;
    let _release = (!cloud_sql).then(|| ReleaseOnDrop { upstream: Arc::clone(&upstream), db_id: database.id.clone() });
    let source = source_name(&database);
    let prepared_db = database.clone();
    let preparation_cancel = cancel.clone();
    let preparing = Arc::clone(&upstream);
    let prepared = tokio::task::spawn_blocking(move || {
        preparing
            .prepare_for_ai(&prepared_db, &preparation_cancel, &ai)
            .map_err(|error| SqlError::Failed(error.sentence().to_string()))
    })
    .await
    .map_err(|error| SqlError::Failed(error.to_string()))??;
    if cancel.is_cancelled() {
        return Err(SqlError::Rejected("Request canceled.".into()));
    }
    recheck().map_err(SqlError::Rejected)?;
    let dial = upstream.connect(&database.id, Some(prepared.material));
    let stream = tokio::time::timeout(NETWORK_TIMEOUT, dial.stream)
        .await
        .map_err(|_| SqlError::Failed(format!("{source} connection timed out.")))?
        .map_err(|error| SqlError::Failed(error.to_string()))?;
    if cancel.is_cancelled() {
        return Err(SqlError::Rejected("Request canceled.".into()));
    }
    recheck().map_err(SqlError::Rejected)?;
    let result = if cloud_sql {
        run_on_stream_checked(
            stream,
            &prepared.user,
            &database.default_database,
            &sql,
            mode,
            Some(&cancel),
            Some(&recheck),
        )
        .await
    } else {
        let login = ServerLogin {
            user: &prepared.user,
            password: prepared.password.as_ref(),
            database: &database.default_database,
            options: database.server.as_ref().and_then(|server| server.options.as_deref()),
        };
        let wrong_password = || {
            let saved_refused = upstream.wrong_password(&database, prepared.material);
            wrong_password_sentence(&prepared.user, &database, saved_refused)
        };
        run_in_transaction(stream, login, &sql, mode, Some(&cancel), Some(&recheck), &wrong_password).await
    };
    if cancel.is_cancelled() && mode == SqlMode::Write {
        return Err(SqlError::uncertain("The request was canceled while the write was running."));
    }
    if cancel.is_cancelled() {
        return Err(SqlError::Rejected("Request canceled.".into()));
    }
    result
}

#[derive(Debug, Serialize)]
pub(crate) struct SqlResult {
    pub columns: Vec<String>,
    pub column_types: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub truncated: bool,
    pub affected_rows: Option<u64>,
}

fn valid_sql(sql: &str) -> Result<(), SqlError> {
    valid_sql_within(sql, MAX_SQL_BYTES)
}

pub(crate) fn valid_sql_within(sql: &str, max_bytes: usize) -> Result<(), SqlError> {
    if sql.trim().is_empty()
        || sql.len() > max_bytes
        || sql.chars().any(|c| {
            (c.is_control() && c != '\n' && c != '\t')
                || crate::session::auth::is_deceptive_format(c)
        })
    {
        return Err(SqlError::Rejected(format!(
            "Provide one SQL statement of at most {} KiB without control or deceptive format characters.",
            max_bytes / 1024
        )));
    }
    Ok(())
}

pub(crate) fn validate_sql(sql: &str) -> Result<(), SqlError> {
    valid_sql(sql)
}

fn client_config(iam_user: &str, database: &str, mode: SqlMode) -> Config {
    let mut config = Config::new();
    config
        .user(iam_user)
        .dbname(database)
        .application_name("Lunport AI");
    let options = match mode {
        SqlMode::Read => format!(
            "-c statement_timeout={STATEMENT_TIMEOUT_MS} -c cloudsql_session_read_only=locked"
        ),
        SqlMode::Write => format!("-c statement_timeout={STATEMENT_TIMEOUT_MS}"),
    };
    config.options(&options);
    config
}

#[cfg(test)]
pub(crate) async fn run_on_stream(
    stream: BoxStream,
    iam_user: &str,
    database: &str,
    sql: &str,
    mode: SqlMode,
) -> Result<SqlResult, SqlError> {
    run_on_stream_checked(stream, iam_user, database, sql, mode, None, None).await
}

async fn wait_cancel(cancel: Option<&CancelToken>) {
    let Some(cancel) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    while !cancel.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_on_stream_checked(
    stream: BoxStream,
    iam_user: &str,
    database: &str,
    sql: &str,
    mode: SqlMode,
    cancel: Option<&CancelToken>,
    recheck: Option<&dyn Fn() -> Result<(), String>>,
) -> Result<SqlResult, SqlError> {
    valid_sql(sql)?;
    let config = client_config(iam_user, database, mode);
    let (client, connection) = tokio::time::timeout(
        NETWORK_TIMEOUT,
        config.connect_raw(InboundCap::new(stream, "Cloud SQL"), NoTls),
    )
    .await
    .map_err(|_| SqlError::Failed("Cloud SQL sign-in timed out.".into()))?
    .map_err(|error| SqlError::Failed(error.to_string()))?;
    let driver = tokio::spawn(async move { connection.await });
    let result = run_statement(&client, sql, mode, cancel, recheck, |error| error.to_string(), |error| error.code().is_some()).await;
    driver.abort();
    result
}

/// Prepares `sql` and runs it on `client`: a write's affected rows, or a read's rows, cut short at the row and byte limits. A failure is
/// told in `words`' sentence of its error. A write whose answer `refused` is a refusal did not happen; any other failure of its answer
/// leaves its outcome uncertain. The prepared statement is dropped by the time it answers.
async fn run_statement(
    client: &Client,
    sql: &str,
    mode: SqlMode,
    cancel: Option<&CancelToken>,
    recheck: Option<&dyn Fn() -> Result<(), String>>,
    words: fn(&tokio_postgres::Error) -> String,
    refused: fn(&tokio_postgres::Error) -> bool,
) -> Result<SqlResult, SqlError> {
    // Preparing through the extended protocol rejects a second statement before execution.
    let statement = tokio::time::timeout(NETWORK_TIMEOUT, client.prepare(sql)).await
        .map_err(|_| SqlError::Failed("SQL preparation timed out.".into()))?
        .map_err(|error| SqlError::Rejected(words(&error)))?;
    if let Some(recheck) = recheck { recheck().map_err(SqlError::Rejected)?; }
    if mode == SqlMode::Write {
        if !statement.columns().is_empty() { return Err(SqlError::Rejected("Write statements must not return rows. Remove RETURNING and retry.".into())); }
        if cancel.is_some_and(CancelToken::is_cancelled) { return Err(SqlError::Rejected("Request canceled before execution.".into())); }
        let affected = tokio::select! {
            result = tokio::time::timeout(NETWORK_TIMEOUT, client.execute(&statement, &[])) => result,
            () = wait_cancel(cancel) => return Err(SqlError::uncertain("The request was canceled while the write was running.")),
        }
            .map_err(|_| SqlError::uncertain("The database did not answer before the timeout."))?
            .map_err(|error| {
            if refused(&error) { SqlError::Rejected(words(&error)) } else { SqlError::uncertain(&words(&error)) }
        })?;
        return Ok(SqlResult { columns: vec![], column_types: vec![], rows: vec![], truncated: false, affected_rows: Some(affected) });
    }
    let columns = statement.columns().iter().map(|column| column.name().to_string()).collect();
    let column_types = statement.columns().iter().map(|column| column.type_().name().to_string()).collect();
    let mut result = SqlResult { columns, column_types, rows: Vec::new(), truncated: false, affected_rows: None };
    let mut bytes = serde_json::to_vec(&result).map_err(|error| SqlError::Failed(error.to_string()))?.len();
    if bytes + 16 > MAX_RESULT_BYTES { return Err(SqlError::Rejected("Query column metadata exceeds the response limit.".into())); }
    let messages = tokio::select! {
        result = tokio::time::timeout(NETWORK_TIMEOUT, client.simple_query_raw(sql)) => result,
        () = wait_cancel(cancel) => return Err(SqlError::Rejected("Request canceled.".into())),
    }
        .map_err(|_| SqlError::Failed("SQL query timed out.".into()))?
        .map_err(|error| SqlError::Failed(words(&error)))?;
    tokio::pin!(messages);
    while let Some(message) = tokio::select! {
        result = tokio::time::timeout(NETWORK_TIMEOUT, messages.try_next()) => result,
        () = wait_cancel(cancel) => return Err(SqlError::Rejected("Request canceled.".into())),
    }
        .map_err(|_| SqlError::Failed("SQL query timed out.".into()))?
        .map_err(|error| SqlError::Failed(words(&error)))? {
        if let SimpleQueryMessage::Row(row) = message {
            if result.rows.len() >= MAX_ROWS {
                result.truncated = true;
                break;
            }
            let values: Vec<Option<String>> = (0..row.len()).map(|index| row.get(index).map(str::to_string)).collect();
            let row_bytes = serde_json::to_vec(&values).map_err(|error| SqlError::Failed(error.to_string()))?.len() + 1;
            if bytes + row_bytes + 16 > MAX_RESULT_BYTES {
                result.truncated = true;
                break;
            }
            bytes += row_bytes;
            result.rows.push(values);
        }
    }
    drop(statement);
    Ok(result)
}

/// How a statement signs in to a PostgreSQL server that is not Cloud SQL.
struct ServerLogin<'a> {
    user: &'a str,
    password: Option<&'a Zeroizing<String>>,
    database: &'a str,
    /// The record's own startup options; nothing else goes in the startup, since a connection pooler refuses parameters it does not know.
    options: Option<&'a str>,
}

/// The sign-in of `login`: its user, its password when it has one, its database, the application name, and the record's own options
/// when there are some. The statement timeout and read-only are set inside the transaction instead.
fn server_config(login: &ServerLogin<'_>) -> Config {
    let mut config = Config::new();
    config.user(login.user).dbname(login.database).application_name("Lunport AI");
    if let Some(password) = login.password {
        config.password(password.as_bytes());
    }
    if let Some(options) = login.options {
        config.options(options);
    }
    config
}

/// Runs `sql` on a PostgreSQL server that is not Cloud SQL, in a transaction of its own: `BEGIN READ ONLY` for a read, `BEGIN` for a
/// write, then the statement timeout for this transaction alone, then the statement. A read always rolls back, even one that succeeded:
/// the connection is used once, so nothing is lost, and through a connection pooler in transaction mode a session setting the statement
/// made would otherwise stay on a server connection the pooler's other clients get next. A write commits when it ran and rolls back
/// when it did not: any answer of the database to the statement itself is a refusal, since nothing commits before `COMMIT`. A cancel, a
/// time-out or a connection that ends with no answer while the statement runs leaves its outcome uncertain, as does a commit the
/// database did not confirm. A sign-in refused for a wrong password is answered with `wrong_password`'s sentence.
async fn run_in_transaction(
    stream: BoxStream,
    login: ServerLogin<'_>,
    sql: &str,
    mode: SqlMode,
    cancel: Option<&CancelToken>,
    recheck: Option<&dyn Fn() -> Result<(), String>>,
    wrong_password: &dyn Fn() -> String,
) -> Result<SqlResult, SqlError> {
    valid_sql(sql)?;
    let capped = InboundCap::new(stream, "The database");
    let exceeded = Arc::clone(&capped.exceeded);
    let (client, connection) = tokio::time::timeout(
        NETWORK_TIMEOUT,
        server_config(&login).connect_raw(capped, NoTls),
    )
    .await
    .map_err(|_| SqlError::Failed("The database sign-in timed out.".into()))?
    .map_err(|error| match error.code() {
        Some(code) if *code == SqlState::INVALID_PASSWORD => SqlError::Failed(wrong_password()),
        _ => SqlError::Failed(server_message(&error)),
    })?;
    let driver = tokio::spawn(async move { connection.await });
    let result = async {
        let begin = if mode == SqlMode::Read { "BEGIN READ ONLY" } else { "BEGIN" };
        // A transaction that did not begin has nothing to end.
        simple(&client, begin).await.map_err(SqlError::Failed)?;
        if let Err(error) = simple(&client, &format!("SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")).await {
            roll_back(&client, cancel).await;
            return Err(SqlError::Failed(error));
        }
        // Before `COMMIT` is sent nothing can have committed: any answer of the database to the statement is a refusal.
        let ran = run_statement(&client, sql, mode, cancel, recheck, server_message, |error| error.as_db_error().is_some()).await;
        if mode == SqlMode::Read {
            // A read keeps the rows it collected even when the rollback goes unanswered (a result cut short may still be streaming
            // past the read limit): the connection closes after it, which ends the transaction.
            roll_back(&client, cancel).await;
            return ran;
        }
        let ran = match ran {
            Ok(ran) => ran,
            Err(error) => {
                roll_back(&client, cancel).await;
                return Err(error);
            }
        };
        match tokio::time::timeout(NETWORK_TIMEOUT, client.batch_execute("COMMIT")).await {
            Ok(Ok(())) => Ok(ran),
            Ok(Err(error)) if is_refusal(&error) => {
                roll_back(&client, cancel).await;
                Err(SqlError::Rejected(server_message(&error)))
            }
            // Any other answer may have come after the commit took effect, as from a server shut down while it waits for a synchronous
            // standby, and the connection may or may not have ended with it.
            Ok(Err(error)) if error.as_db_error().is_some() => Err(SqlError::Uncertain(format!(
                "The database did not confirm the commit: {}. Check the database before retrying.",
                server_message(&error)
            ))),
            Ok(Err(_)) => Err(SqlError::uncertain("The database connection ended before it answered the commit.")),
            Err(_) => Err(SqlError::uncertain("The database did not answer the commit before the timeout.")),
        }
    }
    .await;
    driver.abort();
    match result {
        // The client library tells a connection the read limit ended only as a connection that closed.
        Err(SqlError::Failed(_)) if exceeded.load(Ordering::SeqCst) => Err(SqlError::Failed(InboundCap::sentence("The database"))),
        result => result,
    }
}

/// Sends `command` as a simple query, bounded by the network timeout; the error is the sentence of why it failed.
async fn simple(client: &Client, command: &str) -> Result<(), String> {
    match tokio::time::timeout(NETWORK_TIMEOUT, client.batch_execute(command)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(server_message(&error)),
        Err(_) => Err("The database did not answer before the timeout.".into()),
    }
}

/// The sentence of a PostgreSQL server's error: the server's own message when it answered with one, else what went wrong on the way,
/// such as the read limit or the refusal of a password in clear text, rather than the client library's general words around it.
fn server_message(error: &tokio_postgres::Error) -> String {
    match (error.as_db_error(), std::error::Error::source(error)) {
        (Some(db), _) => db.message().to_string(),
        (None, Some(cause)) => cause.to_string(),
        (None, None) => error.to_string(),
    }
}

/// Whether the server refused a `COMMIT` on a connection that is still open: an answer of severity `ERROR` whose SQLSTATE is not of
/// class `57` (operator intervention, such as a shutdown) or `08` (connection exception). Anything else (`FATAL`, `PANIC`, those classes,
/// no answer at all) may have come after the commit took effect.
fn is_refusal(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|db| {
        let severity = db.parsed_severity().map_or(db.severity() == "ERROR", |severity| severity == Severity::Error);
        let code = db.code().code();
        severity && !code.starts_with("57") && !code.starts_with("08")
    })
}

/// Ends the transaction with `ROLLBACK`, bounded by the network timeout. A canceled request sends none: its statement may still be
/// running, and a rollback queued behind it would wait for it. Whatever the rollback's fate, the connection closes right after, which
/// ends a transaction still open.
async fn roll_back(client: &Client, cancel: Option<&CancelToken>) {
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return;
    }
    let _ = simple(client, "ROLLBACK").await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::database_ports::{Dialling, NotReady, Prepared};
    use crate::session::pg_fake::*;
    use crate::sync::databases::{DatabaseEngine, DatabaseEnvironment, DatabaseNetwork, ServerTarget, TlsMode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn inbound_limit_stops_a_large_row_before_postgres_can_buffer_it() {
        let (client, mut peer) = tokio::io::duplex(8192);
        let writer = tokio::spawn(async move {
            let _ = peer.write_all(&vec![b'x'; MAX_INBOUND_BYTES + 1]).await;
        });
        let mut limited = InboundCap::new(Box::new(client), "Cloud SQL");
        let mut received = Vec::new();
        let error = limited.read_to_end(&mut received).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(received.len(), MAX_INBOUND_BYTES);
        writer.abort();
    }

    #[tokio::test]
    async fn direct_read_uses_locked_cloud_sql_session_and_returns_text_rows() {
        let (client, mut peer) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let startup = accept_startup(&mut peer).await;
            assert!(startup.contains("frank@example.com"));
            assert!(startup.contains("cloudsql_session_read_only=locked"));
            assert!(!startup.contains("password"));
            answer_prepare(&mut peer, &[("answer", 25)]).await;
            assert_eq!(expect_query(&mut peer).await, "SELECT 1");
            peer.write_all(&frame(b'T', &row_description(&[("answer", 25)])))
                .await
                .unwrap();
            peer.write_all(&frame(b'D', &data_row(&[Some("1")])))
                .await
                .unwrap();
            peer.write_all(&frame(b'C', b"SELECT 1\0")).await.unwrap();
            peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        });

        let result = run_on_stream(
            Box::new(client),
            "frank@example.com",
            "postgres",
            "SELECT 1",
            SqlMode::Read,
        )
        .await
        .unwrap();
        assert_eq!(result.columns, vec!["answer"]);
        assert_eq!(result.rows, vec![vec![Some("1".into())]]);
        assert!(!result.truncated);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn lost_write_response_reports_uncertain_outcome() {
        let (client, mut peer) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let startup = accept_startup(&mut peer).await;
            assert!(!startup.contains("cloudsql_session_read_only"));
            answer_prepare(&mut peer, &[]).await;
            loop {
                let (kind, _) = read_frame(&mut peer).await;
                if kind == b'S' {
                    break;
                }
            }
            // The write may have committed before the connection was lost.
        });
        let error = run_on_stream(
            Box::new(client),
            "frank@example.com",
            "postgres",
            "UPDATE items SET checked = true",
            SqlMode::Write,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, SqlError::Uncertain(_)), "{error:?}");
        // Cloud SQL's sentence is as it was.
        assert!(
            error.to_string().starts_with("The write outcome is uncertain because the database connection ended before it answered. Check the database before retrying. "),
            "{error}"
        );
        server.await.unwrap();
    }

    /// An upstream for a PostgreSQL server that hands out one end of a duplex as its connection and counts what it is asked.
    struct TestUpstream {
        stream: Mutex<Option<BoxStream>>,
        password: Option<&'static str>,
        prepared: AtomicUsize,
        dialled: AtomicUsize,
        released: AtomicUsize,
        wrong_passwords: AtomicUsize,
    }
    impl TestUpstream {
        fn new(stream: Option<tokio::io::DuplexStream>, password: Option<&'static str>) -> Arc<TestUpstream> {
            Arc::new(TestUpstream {
                stream: Mutex::new(stream.map(|stream| Box::new(stream) as BoxStream)),
                password,
                prepared: AtomicUsize::new(0),
                dialled: AtomicUsize::new(0),
                released: AtomicUsize::new(0),
                wrong_passwords: AtomicUsize::new(0),
            })
        }
    }
    impl Upstream for TestUpstream {
        fn prepare(&self, db: &SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            let user = db.server.as_ref().unwrap().user.clone();
            Ok(Prepared { user, material: 1, password: self.password.map(|password| Zeroizing::new(password.to_string())) })
        }
        fn connect(&self, _: &str, _: Option<u64>) -> Dialling {
            self.dialled.fetch_add(1, Ordering::SeqCst);
            let stream = self.stream.lock().unwrap().take();
            Dialling {
                material: Some(1),
                stream: Box::pin(async move { stream.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no connection")) }),
            }
        }
        fn forget(&self, _: &str, _: u64) {}
        fn release(&self, _: &str) {
            self.released.fetch_add(1, Ordering::SeqCst);
        }
        fn wrong_password(&self, _: &SavedDatabase, _: u64) -> bool {
            self.wrong_passwords.fetch_add(1, Ordering::SeqCst);
            false
        }
    }

    /// The PostgreSQL server `orders` on `db.example.com`, signed in to as `app`, with the startup options `options`.
    fn server_database(options: Option<&str>) -> SavedDatabase {
        SavedDatabase {
            id: "00000000000000b1".into(),
            name: "orders".into(),
            engine: DatabaseEngine::Postgres,
            project: String::new(),
            region: String::new(),
            instance: String::new(),
            environment: DatabaseEnvironment::Dev,
            network: DatabaseNetwork::Public,
            via_host: None,
            account: None,
            default_database: "orders".into(),
            pam: None,
            local_port: None,
            server: Some(ServerTarget {
                host: "db.example.com".into(),
                port: 5432,
                user: "app".into(),
                tls: TlsMode::Require,
                ca_pem: None,
                options: options.map(str::to_owned),
            }),
            file: None,
        }
    }

    fn cloud_sql_database() -> SavedDatabase {
        SavedDatabase {
            project: "acme-dev-654321".into(),
            region: "asia-east1".into(),
            instance: "orders-pg".into(),
            account: Some("frank@example.com".into()),
            server: None,
            ..server_database(None)
        }
    }

    async fn run_server(upstream: &Arc<TestUpstream>, database: SavedDatabase, sql: &str, mode: SqlMode) -> Result<SqlResult, SqlError> {
        let ai = AiAsker { client: "Claude".into(), unreviewed: None, grant: None };
        run_with_upstream(upstream.clone(), database, sql.to_string(), mode, ai, CancelToken::default(), || Ok(())).await
    }

    /// Expects `begin` and the statement timeout as the next things sent, and answers them.
    async fn answer_transaction_start(peer: &mut tokio::io::DuplexStream, begin: &str) {
        assert_eq!(expect_query_next(peer).await, begin);
        answer_command(peer, "BEGIN").await;
        assert_eq!(expect_query_next(peer).await, "SET LOCAL statement_timeout = 30000");
        answer_command(peer, "SET").await;
    }

    /// Expects `command` as the next thing sent, and answers it.
    async fn answer_end(peer: &mut tokio::io::DuplexStream, command: &str) {
        assert_eq!(expect_query_next(peer).await, command);
        answer_command(peer, command).await;
    }

    async fn answer_failure(peer: &mut tokio::io::DuplexStream, sqlstate: &str, message: &str) {
        peer.write_all(&frame(b'E', &error_response(sqlstate, message, None))).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
    }

    #[tokio::test]
    async fn read_runs_in_a_read_only_transaction_and_rolls_back() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN READ ONLY").await;
            answer_prepare(&mut peer, &[("id", 23)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
            peer.write_all(&frame(b'T', &row_description(&[("id", 23)]))).await.unwrap();
            peer.write_all(&frame(b'D', &data_row(&[Some("7")]))).await.unwrap();
            peer.write_all(&frame(b'C', b"SELECT 1\0")).await.unwrap();
            peer.write_all(&frame(b'Z', b"T")).await.unwrap();
            // A read never commits, even one that succeeded.
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let result = run_server(&upstream, server_database(None), "SELECT id FROM orders", SqlMode::Read).await.unwrap();
        assert_eq!(result.columns, vec!["id"]);
        assert_eq!(result.rows, vec![vec![Some("7".into())]]);
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();

        // A read that fails rolls back too.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN READ ONLY").await;
            answer_prepare(&mut peer, &[("ratio", 23)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT 1 / 0 AS ratio");
            answer_failure(&mut peer, "22012", "division by zero").await;
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "SELECT 1 / 0 AS ratio", SqlMode::Read).await.unwrap_err();
        assert!(matches!(&error, SqlError::Failed(message) if message.contains("division by zero")), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_read_cut_short_keeps_its_rows_when_the_rollback_cannot_be_answered() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN READ ONLY").await;
            answer_prepare(&mut peer, &[("blob", 25)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT blob FROM files");
            let _ = peer.write_all(&frame(b'T', &row_description(&[("blob", 25)]))).await;
            // More than the connection may read in all: the rest of the result runs past the limit before the rollback's answer.
            let value = "x".repeat(8 * 1024);
            for _ in 0..80 {
                if peer.write_all(&frame(b'D', &data_row(&[Some(&value)]))).await.is_err() {
                    break;
                }
            }
        });
        let result = run_server(&upstream, server_database(None), "SELECT blob FROM files", SqlMode::Read).await.unwrap();
        assert!(result.truncated);
        assert!(!result.rows.is_empty());
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn write_commits() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            answer_execute(&mut peer, "UPDATE 3").await;
            answer_end(&mut peer, "COMMIT").await;
            peer
        });
        let result = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap();
        assert_eq!(result.affected_rows, Some(3));
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_write_that_does_not_run_rolls_back() {
        // A statement that returns rows is refused before it runs.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[("id", 23)]).await;
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true RETURNING id", SqlMode::Write)
            .await
            .unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message.contains("RETURNING")), "{error:?}");
        server.await.unwrap();

        // A statement the server refuses is rolled back, not committed.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            loop {
                if read_frame(&mut peer).await.0 == b'S' {
                    break;
                }
            }
            answer_failure(&mut peer, "23505", "duplicate key value violates unique constraint").await;
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "INSERT INTO items VALUES (1)", SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message.contains("duplicate key")), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn lost_commit_answer_is_uncertain() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            answer_execute(&mut peer, "UPDATE 3").await;
            assert_eq!(expect_query_next(&mut peer).await, "COMMIT");
            // The commit may have happened before the connection was lost.
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(error, SqlError::Uncertain(_)), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn an_error_answer_to_commit_is_rejected() {
        // A commit the server refuses on a connection that stays open did not happen, and says why.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            answer_execute(&mut peer, "UPDATE 3").await;
            assert_eq!(expect_query_next(&mut peer).await, "COMMIT");
            answer_failure(&mut peer, "40001", "could not serialize access due to concurrent update").await;
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message == "could not serialize access due to concurrent update"), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_fatal_answer_to_commit_is_uncertain() {
        // A server shut down while it waits for a synchronous standby has committed locally, and ends the connection.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            answer_execute(&mut peer, "UPDATE 3").await;
            assert_eq!(expect_query_next(&mut peer).await, "COMMIT");
            let fatal = fatal_response("57P01", "terminating connection due to administrator command");
            peer.write_all(&frame(b'E', &fatal)).await.unwrap();
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Uncertain(_)), "{error:?}");
        // The connection may still be open: the sentence does not say it ended.
        assert_eq!(
            error.to_string(),
            "The database did not confirm the commit: terminating connection due to administrator command. Check the database before retrying."
        );
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();

        // An ERROR of class 57 or 08 is not taken for a refusal either.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            answer_execute(&mut peer, "UPDATE 3").await;
            assert_eq!(expect_query_next(&mut peer).await, "COMMIT");
            answer_failure(&mut peer, "57014", "canceling statement due to user request").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(error, SqlError::Uncertain(_)), "{error:?}");
        server.await.unwrap();
    }

    /// Expects the write's Bind, Execute and Sync after its prepare.
    async fn take_execute(peer: &mut tokio::io::DuplexStream) {
        loop {
            if read_frame(peer).await.0 == b'S' {
                break;
            }
        }
    }

    #[tokio::test]
    async fn an_error_answer_to_a_write_is_refused() {
        // Before COMMIT nothing can have committed: the statement timeout Lunport sets ends the statement, and the write did not happen.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            take_execute(&mut peer).await;
            answer_failure(&mut peer, "57014", "canceling statement due to statement timeout").await;
            answer_end(&mut peer, "ROLLBACK").await;
            peer
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message == "canceling statement due to statement timeout"), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_fatal_answer_to_a_write_is_refused() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            take_execute(&mut peer).await;
            let fatal = fatal_response("57P01", "terminating connection due to administrator command");
            peer.write_all(&frame(b'E', &fatal)).await.unwrap();
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message == "terminating connection due to administrator command"), "{error:?}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_connection_that_ends_without_an_answer_to_a_write_is_uncertain() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN").await;
            answer_prepare(&mut peer, &[]).await;
            take_execute(&mut peer).await;
            // The connection ends with no answer from the database.
        });
        let error = run_server(&upstream, server_database(None), "UPDATE items SET checked = true", SqlMode::Write).await.unwrap_err();
        assert!(matches!(error, SqlError::Uncertain(_)), "{error:?}");
        assert!(
            error.to_string().starts_with("The write outcome is uncertain because the database connection ended before it answered. Check the database before retrying. "),
            "{error}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_refused_begin_sends_nothing_more() {
        for (mode, begin) in [(SqlMode::Read, "BEGIN READ ONLY"), (SqlMode::Write, "BEGIN")] {
            let (client, mut peer) = tokio::io::duplex(64 * 1024);
            let upstream = TestUpstream::new(Some(client), None);
            let server = tokio::spawn(async move {
                accept_startup(&mut peer).await;
                assert_eq!(expect_query_next(&mut peer).await, begin);
                answer_failure(&mut peer, "57P03", "the database system is starting up").await;
                // Nothing follows a refused BEGIN: no statement timeout, no Parse, no Query, no end of a transaction.
                let mut rest = Vec::new();
                peer.read_to_end(&mut rest).await.unwrap();
                let kinds: Vec<u8> = frames(&rest).into_iter().filter(|kind| *kind != b'X').collect();
                assert!(kinds.is_empty(), "sent after a refused BEGIN: {kinds:?}");
            });
            let error = run_server(&upstream, server_database(None), "SELECT id FROM orders", mode).await.unwrap_err();
            assert!(matches!(&error, SqlError::Failed(message) if message == "the database system is starting up"), "{error:?}");
            assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
            server.await.unwrap();
        }
    }

    /// The type bytes of the client messages in `bytes`.
    fn frames(mut bytes: &[u8]) -> Vec<u8> {
        let mut kinds = Vec::new();
        while bytes.len() >= 5 {
            let size = u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize;
            kinds.push(bytes[0]);
            bytes = &bytes[(1 + size).min(bytes.len())..];
        }
        kinds
    }

    #[tokio::test]
    async fn the_read_limit_is_named_plainly() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), None);
        let server = tokio::spawn(async move {
            accept_startup(&mut peer).await;
            answer_transaction_start(&mut peer, "BEGIN READ ONLY").await;
            answer_prepare(&mut peer, &[("blob", 25)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT blob FROM files");
            let _ = peer.write_all(&frame(b'T', &row_description(&[("blob", 25)]))).await;
            // One row larger than the connection may read in all.
            let value = "x".repeat(600 * 1024);
            let _ = peer.write_all(&frame(b'D', &data_row(&[Some(&value)]))).await;
        });
        let error = run_server(&upstream, server_database(None), "SELECT blob FROM files", SqlMode::Read).await.unwrap_err();
        assert!(matches!(&error, SqlError::Failed(message) if message == "The database response exceeds the 512 KiB read limit."), "{error:?}");
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn transaction_command_is_rejected() {
        for mode in [SqlMode::Read, SqlMode::Write] {
            for sql in [
                "BEGIN",
                "commit",
                "SET TRANSACTION READ WRITE",
                "rollback",
                ";commit",
                "; prepare transaction 'x'",
                "set local transaction read write",
                "set transaction_read_only = off",
            ] {
                let upstream = TestUpstream::new(None, None);
                let error = run_server(&upstream, server_database(None), sql, mode).await.unwrap_err();
                assert!(
                    matches!(&error, SqlError::Rejected(message)
                        if message == "Transaction commands are not available here: each statement runs in its own transaction."),
                    "{error:?}"
                );
                assert_eq!(upstream.prepared.load(Ordering::SeqCst), 0, "nothing is got ready");
                assert_eq!(upstream.dialled.load(Ordering::SeqCst), 0, "nothing is dialled");
            }
        }
        // Cloud SQL's sessions are locked read-only by the server, and its statements are checked as before.
        assert!(refuse_early(&cloud_sql_database(), "BEGIN").is_ok());
        assert!(refuse_early(&server_database(None), "SET LOCAL statement_timeout = 0").is_ok());
    }

    #[tokio::test]
    async fn no_cloud_sql_options_for_a_postgres_source() {
        for (options, expected) in [(None, None), (Some("-c search_path=app"), Some("-c search_path=app"))] {
            let (client, mut peer) = tokio::io::duplex(64 * 1024);
            let upstream = TestUpstream::new(Some(client), None);
            let server = tokio::spawn(async move { read_startup(&mut peer).await });
            let error = run_server(&upstream, server_database(options), "SELECT 1", SqlMode::Read).await.unwrap_err();
            let startup = server.await.unwrap();
            assert!(startup.contains("user\0app\0"), "{startup:?}");
            assert!(startup.contains("database\0orders\0"), "{startup:?}");
            assert!(startup.contains("application_name\0Lunport AI\0"), "{startup:?}");
            assert!(!startup.contains("cloudsql"), "{startup:?}");
            assert!(!startup.contains("statement_timeout"), "{startup:?}");
            match expected {
                Some(options) => assert!(startup.contains(&format!("options\0{options}\0")), "{startup:?}"),
                None => assert!(!startup.contains("options"), "{startup:?}"),
            }
            assert!(matches!(&error, SqlError::Failed(_)), "{error:?}");
            assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn timeouts_and_limits_name_the_database_not_cloud_sql() {
        assert_eq!(source_name(&server_database(None)), "The database");
        assert_eq!(source_name(&cloud_sql_database()), "Cloud SQL");
    }

    #[tokio::test]
    async fn a_wrong_password_is_forgotten_and_named() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let upstream = TestUpstream::new(Some(client), Some("hunter2"));
        let server = tokio::spawn(async move {
            read_startup(&mut peer).await;
            peer.write_all(&frame(b'R', &3u32.to_be_bytes())).await.unwrap();
            let (kind, body) = read_frame(&mut peer).await;
            assert_eq!((kind, body.as_slice()), (b'p', b"hunter2\0".as_slice()), "the saved password signs in");
            peer.write_all(&frame(b'E', &error_response("28P01", "password authentication failed for user \"app\"", None))).await.unwrap();
            peer
        });
        let error = run_server(&upstream, server_database(None), "SELECT 1", SqlMode::Read).await.unwrap_err();
        assert!(matches!(&error, SqlError::Failed(message) if message == "Wrong password for app on orders."), "{error:?}");
        assert!(!error.to_string().contains("hunter2"));
        assert_eq!(upstream.wrong_passwords.load(Ordering::SeqCst), 1);
        assert_eq!(upstream.released.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[test]
    fn valid_sql_within_names_its_limit() {
        let error = valid_sql_within(&"x".repeat(300 * 1024), 256 * 1024).unwrap_err();
        assert!(format!("{error:?}").contains("256 KiB"), "{error:?}");
        assert!(valid_sql_within("SELECT 1", 256 * 1024).is_ok());
    }
}
