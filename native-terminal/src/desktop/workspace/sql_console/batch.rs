//! Serial execution for one user-initiated run on its original console connection.
use super::ConsoleRun;
use async_channel::Sender;
use std::{future::Future, sync::Arc};
use tokio::sync::watch;

pub(super) enum Event {
    Answer(usize, Result<ConsoleRun, String>),
    CancelError(String),
}

/// Poll the statement and its cancellation on the same task. A request before dispatch skips
/// the statement; one on the wire uses the connection's ordinary PostgreSQL cancel exchange.
pub(super) async fn execute<F, R, C, A>(
    statements: Vec<Arc<str>>,
    mut run: F,
    mut cancel: C,
    mut requests: watch::Receiver<u64>,
    events: Sender<Event>,
) where
    F: FnMut(Arc<str>, bool) -> R,
    R: Future<Output = Result<ConsoleRun, String>>,
    C: FnMut() -> A,
    A: Future<Output = Result<(), String>>,
{
    for (index, statement) in statements.into_iter().enumerate() {
        if events.is_closed() {
            break;
        }
        let canceled = *requests.borrow() != 0;
        if canceled {
            // The first result describes the canceled run even if no statement reached the server.
            if index == 0 {
                let _ = events.send(Event::Answer(0, Ok(ConsoleRun::Canceled { elapsed_ms: 0 }))).await;
            }
            break;
        }
        let query = run(statement, index == 0);
        tokio::pin!(query);
        let answer = loop {
            tokio::select! {
                biased;
                answer = &mut query => break answer,
                change = requests.changed() => {
                    if change.is_err() {
                        // The view closed and its connection is being released.
                        return;
                    }
                    if let Err(error) = cancel().await {
                        if events.send(Event::CancelError(error)).await.is_err() {
                            return;
                        }
                    }
                }
            }
        };
        let finished = matches!(
            &answer,
            Ok(ConsoleRun::Done { .. } | ConsoleRun::Rows { .. })
        );
        if events.send(Event::Answer(index, answer)).await.is_err() || !finished {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::future::ready;

    fn done() -> ConsoleRun {
        ConsoleRun::Done {
            command_tag: "SELECT".into(),
            elapsed_ms: 1,
        }
    }

    #[tokio::test]
    async fn stop_on_failure_cancel_and_transport_error_preserving_prior_results() {
        for failure in [
            Ok(ConsoleRun::Failed {
                message: "error".into(),
                sqlstate: None,
                position: None,
                elapsed_ms: 0,
            }),
            Ok(ConsoleRun::Canceled { elapsed_ms: 0 }),
            Err("Connection ended.".into()),
        ] {
            let (_request, requests) = watch::channel(0);
            let (events, output) = async_channel::unbounded();
            let calls = RefCell::new(Vec::new());
            execute(
                vec!["one".into(), "two".into(), "three".into()],
                |sql, fresh| {
                    let answer = if fresh { Ok(done()) } else { failure.clone() };
                    calls.borrow_mut().push((sql, fresh));
                    ready(answer)
                },
                || ready(Ok(())),
                requests,
                events,
            )
            .await;
            assert_eq!(
                calls.into_inner(),
                [("one".into(), true), ("two".into(), false)]
            );
            assert!(matches!(
                output.recv().await,
                Ok(Event::Answer(0, Ok(ConsoleRun::Done { .. })))
            ));
            assert!(matches!(output.recv().await, Ok(Event::Answer(1, _))));
            assert!(output.recv().await.is_err());
        }
    }

    #[tokio::test]
    async fn user_cancel_stops_following_statements_even_if_current_finishes_successfully() {
        let (request, requests) = watch::channel(0);
        let (events, output) = async_channel::unbounded();
        let (finished, wait) = async_channel::bounded(1);
        execute(
            vec!["one".into(), "two".into()],
            |_, first| {
                assert!(first);
                let wait = wait.clone();
                request.send_replace(1);
                async move {
                    wait.recv().await.unwrap();
                    Ok(done())
                }
            },
            || {
                let finished = finished.clone();
                async move {
                    finished.send(()).await.unwrap();
                    Ok(())
                }
            },
            requests,
            events,
        )
        .await;
        assert!(matches!(output.recv().await, Ok(Event::Answer(0, Ok(_)))));
        assert!(output.recv().await.is_err());
    }

    #[tokio::test]
    async fn cancellation_before_dispatch_reports_canceled_without_running() {
        let (request, requests) = watch::channel(0);
        request.send_replace(1);
        let (events, output) = async_channel::unbounded();
        execute(
            vec!["one".into()],
            |_, _| async { panic!("unexpected dispatch") },
            || ready(Ok(())),
            requests,
            events,
        )
        .await;
        assert!(matches!(
            output.recv().await,
            Ok(Event::Answer(0, Ok(ConsoleRun::Canceled { elapsed_ms: 0 })))
        ));
        assert!(output.recv().await.is_err());
    }
}
