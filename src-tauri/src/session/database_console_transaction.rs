//! How a console session on a database that is not Cloud SQL stays read-only: each statement runs in a read-only transaction of its
//! own, which leaves nothing behind on the session. Such a server has no session lock the session cannot undo, and a connection pooler in
//! transaction mode would pass a session setting on to its other clients. The transaction commands are refused, since they would end or
//! nest that transaction.

use std::future::Future;
use std::sync::Arc;

use tokio::time::Instant;
use tokio_postgres::error::SqlState;

use super::{server_error, top_level_tokens, Answered, ConsoleRun, Inner, ReadOnlyMode, Running, Token, CANCEL_DID_NOT_STOP};

/// What a transaction command is refused with on a session that runs each statement in a transaction of its own.
pub(crate) const TRANSACTION_COMMANDS: &str = "This console is read-only: each statement runs in its own read-only transaction, so transaction commands are not available here.";
/// What follows the server's own message when it refuses to prepare a statement, as a connection pooler in transaction mode may.
const NO_PREPARED_STATEMENTS: &str =
    " This server does not take prepared statements, as a pooler in transaction mode may not. Use its session-mode or direct connection string.";

/// Whether `sql` is a transaction command: its first word outside comments, literals and parentheses, in any letter case, is `BEGIN`,
/// `START`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE` or `PREPARE`, or it begins `SET TRANSACTION` or
/// `SET SESSION CHARACTERISTICS`. Only a whole word counts: `endpoint` is not `END`. `SET LOCAL`, any other `SET` and `SHOW` are not
/// transaction commands.
pub(crate) fn is_transaction_command(sql: &str) -> bool {
    let tokens = top_level_tokens(sql);
    let word = |index: usize| match tokens.get(index) {
        Some(Token::Word(word)) => Some(word.as_str()),
        _ => None,
    };
    match word(0) {
        Some("BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "ABORT" | "SAVEPOINT" | "RELEASE" | "PREPARE") => true,
        Some("SET") => word(1) == Some("TRANSACTION") || (word(1) == Some("SESSION") && word(2) == Some("CHARACTERISTICS")),
        _ => false,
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
        if let Err(error) = self.open_transaction(bound).await? {
            return Ok(Answered::Finished(server_error(&error, running, started)));
        }
        let answered = self.statement(sql, running, bound, started).await?;
        match self.close_transaction(answered.clean()).await? {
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
    /// doubt, so it ends the session; so does a connection that is gone (the outer `Err`, the sentence of a session that ended).
    pub(super) async fn close_transaction(&self, commit: bool) -> Result<Result<(), tokio_postgres::Error>, String> {
        self.state.lock().unwrap().running = None;
        self.cancels_closed().await;
        if commit {
            match self.client.batch_execute("COMMIT").await {
                Ok(()) => return Ok(Ok(())),
                Err(error) if error.as_db_error().is_some() => {
                    self.roll_back().await?;
                    return Ok(Err(error));
                }
                Err(_) => return Err(self.lost()),
            }
        }
        self.roll_back().await?;
        Ok(Ok(()))
    }

    /// Sends `ROLLBACK`; any failure ends the session with the ended sentence.
    async fn roll_back(&self) -> Result<(), String> {
        self.client.batch_execute("ROLLBACK").await.map_err(|_| self.lost())
    }

    /// The answer to a statement the server refused to prepare, as `server_error` gives it. In `Transaction` mode a refusal of prepared
    /// statements as such says what to connect with instead.
    pub(super) fn prepare_refused(&self, error: &tokio_postgres::Error, running: &Running, started: Instant) -> ConsoleRun {
        let mut run = server_error(error, running, started);
        if self.mode == ReadOnlyMode::Transaction && takes_no_prepared_statements(error) {
            if let ConsoleRun::Failed { message, .. } = &mut run {
                message.push_str(NO_PREPARED_STATEMENTS);
            }
        }
        run
    }
}
