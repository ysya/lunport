//! How a console session on a database that is not Cloud SQL stays read-only: each statement runs in a read-only transaction of its
//! own, and no statement runs outside one. Such a server has no session lock the session cannot undo, and a read-only session setting
//! would pass, through a connection pooler in transaction mode, to the pooler's other clients. The transaction commands, and the settings
//! that make a transaction writable, are refused, since they would end, nest or loosen that transaction.
//!
//! The transaction keeps the statement from writing data; it does not keep the session as it was. What a read-only transaction allows
//! and a statement that succeeds commits stays on the connection: a plain `SET` of a setting, `SET ROLE`, a session advisory lock. Behind
//! a pooler in transaction mode it stays on the server connection the pooler gives to its other clients next.

use std::future::Future;
use std::sync::Arc;

use tokio::time::Instant;
use tokio_postgres::error::SqlState;

use super::{server_error, statement_tokens, Answered, ConsoleRun, Inner, ReadOnlyMode, Running, Token, CANCEL_DID_NOT_STOP, CANCEL_WITHIN, ENDED};

/// What a transaction command is refused with on a session that runs each statement in a transaction of its own.
pub(crate) const TRANSACTION_COMMANDS: &str = "This console is read-only: each statement runs in its own read-only transaction, so transaction commands are not available here.";
/// What follows the server's own message when it refuses to prepare a statement, as a connection pooler in transaction mode may.
const NO_PREPARED_STATEMENTS: &str =
    "This server does not take prepared statements, as a pooler in transaction mode may not. Use its session-mode or direct connection string.";

/// Whether `sql` is a transaction command. Its first word outside comments, literals and parentheses, past any semicolons before it and
/// in any letter case, decides: `BEGIN`, `START`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE` and `PREPARE` are; so is
/// a `SET` whose next word, after an optional `SESSION` or `LOCAL`, is `TRANSACTION` or `transaction_read_only`, a
/// `SET SESSION CHARACTERISTICS` and a `RESET transaction_read_only`. Only a whole word counts: `endpoint` is not `END`. Any other `SET`
/// (`SET search_path`, `SET LOCAL statement_timeout`, `SET default_transaction_read_only`), `RESET ALL` and `SHOW` are not.
pub(crate) fn is_transaction_command(sql: &str) -> bool {
    let tokens = statement_tokens(sql);
    let word = |index: usize| match tokens.get(index) {
        Some(Token::Word(word)) => Some(word.as_str()),
        _ => None,
    };
    match word(0) {
        Some("BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "ABORT" | "SAVEPOINT" | "RELEASE" | "PREPARE") => true,
        Some("SET") => {
            let setting = if matches!(word(1), Some("SESSION" | "LOCAL")) { 2 } else { 1 };
            matches!(word(setting), Some("TRANSACTION" | "TRANSACTION_READ_ONLY"))
                || (word(1) == Some("SESSION") && word(2) == Some("CHARACTERISTICS"))
        }
        Some("RESET") => word(1) == Some("TRANSACTION_READ_ONLY"),
        _ => false,
    }
}

/// A transaction of the session's from the moment `BEGIN READ ONLY` is sent until the command that ends it was answered. When it is
/// dropped before then (the future that held it was dropped), it ends the session, so that a later statement never runs inside a
/// transaction left open.
pub(super) struct OpenTransaction<'a> {
    inner: &'a Inner,
    open: bool,
}

impl<'a> OpenTransaction<'a> {
    pub(super) fn new(inner: &'a Inner) -> Self {
        OpenTransaction { inner, open: true }
    }

    /// The transaction's closing statement was answered, the transaction never began, or the session ended.
    pub(super) fn closed(mut self) {
        self.open = false;
    }
}

impl Drop for OpenTransaction<'_> {
    fn drop(&mut self) {
        if self.open {
            self.inner.end(ENDED);
        }
    }
}

/// Whether the server refused to prepare a statement because it takes no prepared statements: `0A000` (feature_not_supported) with a
/// message that says so.
fn takes_no_prepared_statements(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|db| {
        *db.code() == SqlState::FEATURE_NOT_SUPPORTED && db.message().to_ascii_lowercase().contains("prepared statement")
    })
}

impl Inner {
    /// Runs the person's `sql` as `statement` does, inside a read-only transaction of its own that commits when the server reported no
    /// error and rolls back otherwise, after a failure, a cancel or a result cut short. When the transaction cannot begin, the statement
    /// is not sent and that failure is the answer.
    pub(super) async fn statement_in_transaction(
        self: &Arc<Self>,
        sql: &str,
        running: &Arc<Running>,
        bound: &mut (impl Future<Output = ()> + Unpin),
        started: Instant,
    ) -> Result<Answered, String> {
        // Armed before `BEGIN READ ONLY` goes out: a run dropped while it waits for the answer may leave a transaction begun.
        let open = OpenTransaction::new(self);
        if let Err(error) = self.open_transaction(bound).await? {
            open.closed();
            return Ok(Answered::Finished(server_error(&error, running, started)));
        }
        // A statement that answers Err ended the session, and the transaction with it.
        let answered = self.statement(sql, running, bound, started).await?;
        let closed = self.close_transaction(answered.clean()).await;
        open.closed();
        match closed? {
            Ok(()) => Ok(answered),
            Err(error) => Ok(Answered::Finished(super::failed(&error, started))),
        }
    }

    /// Sends `BEGIN READ ONLY`. The inner `Err` is the server's refusal, and no transaction began; the outer one is the sentence of a
    /// session that ended.
    pub(super) async fn open_transaction(
        &self,
        bound: &mut (impl Future<Output = ()> + Unpin),
    ) -> Result<Result<(), tokio_postgres::Error>, String> {
        let begun = tokio::select! {
            begun = self.client.batch_execute("BEGIN READ ONLY") => begun,
            () = &mut *bound => {
                self.end(CANCEL_DID_NOT_STOP);
                return Err(CANCEL_DID_NOT_STOP.to_string());
            }
        };
        match begun {
            Ok(()) => Ok(Ok(())),
            Err(error) if error.as_db_error().is_some() => Ok(Err(error)),
            Err(_) => Err(self.lost()),
        }
    }

    /// Ends the statement's transaction with `COMMIT`, or with `ROLLBACK` when `commit` is false. The statement stops being the running
    /// one first, and the cancel requests sent for it are waited for, so that none reaches the command that ends the transaction. The
    /// inner `Err` is a `COMMIT` the server refused, which is then rolled back. A `ROLLBACK` the server refuses leaves the transaction in
    /// doubt, so it ends the session; so does a connection that is gone (the outer `Err`, the sentence of a session that ended). Neither
    /// command can be cancelled, so each is waited for `CANCEL_WITHIN` at most: one unanswered by then ends the session as a lost
    /// connection does.
    pub(super) async fn close_transaction(&self, commit: bool) -> Result<Result<(), tokio_postgres::Error>, String> {
        self.state.lock().unwrap().running = None;
        self.cancels_closed().await;
        if commit {
            match tokio::time::timeout(CANCEL_WITHIN, self.client.batch_execute("COMMIT")).await {
                Ok(Ok(())) => return Ok(Ok(())),
                Ok(Err(error)) if error.as_db_error().is_some() => {
                    self.roll_back().await?;
                    return Ok(Err(error));
                }
                Ok(Err(_)) | Err(_) => return Err(self.lost()),
            }
        }
        self.roll_back().await?;
        Ok(Ok(()))
    }

    /// Sends `ROLLBACK`, waited for `CANCEL_WITHIN` at most; any failure ends the session with the ended sentence.
    async fn roll_back(&self) -> Result<(), String> {
        match tokio::time::timeout(CANCEL_WITHIN, self.client.batch_execute("ROLLBACK")).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) | Err(_) => Err(self.lost()),
        }
    }

    /// The answer to a statement the server refused to prepare, as `server_error` gives it. In `Transaction` mode a refusal of prepared
    /// statements as such says what to connect with instead.
    pub(super) fn prepare_refused(&self, error: &tokio_postgres::Error, running: &Running, started: Instant) -> ConsoleRun {
        let mut run = server_error(error, running, started);
        if self.mode == ReadOnlyMode::Transaction && takes_no_prepared_statements(error) {
            if let ConsoleRun::Failed { message, .. } = &mut run {
                if !message.ends_with(['.', '!', '?']) {
                    message.push('.');
                }
                message.push(' ');
                message.push_str(NO_PREPARED_STATEMENTS);
            }
        }
        run
    }
}
