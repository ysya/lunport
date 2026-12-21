use super::*;
use crate::session::pg_fake::*;
use futures_util::FutureExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot};

fn login(read_only: ReadOnlyMode) -> ConsoleLogin {
    ConsoleLogin {
        user: "frank@example.com".into(),
        password: None,
        database: "orders".into(),
        read_only,
        options: None,
    }
}

/// A cancel dial that hands the test the server end of every cancel connection it opens.
fn cancel_line() -> (CancelDial, mpsc::UnboundedReceiver<DuplexStream>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let dial: CancelDial = Arc::new(move || {
        let (client, server) = tokio::io::duplex(1024);
        let _ = sender.send(server);
        async move { Ok(Box::new(client) as BoxStream) }.boxed()
    });
    (dial, receiver)
}

fn unreachable_dial() -> CancelDial {
    Arc::new(|| async { Err(io::Error::other("no route to the instance")) }.boxed())
}

/// Answers a `SHOW` query with one text row.
async fn answer_show(peer: &mut DuplexStream, name: &str, value: &str) {
    assert_eq!(expect_query(peer).await, format!("SHOW {name}"));
    peer.write_all(&frame(b'T', &row_description(&[(name, 25)])))
        .await
        .unwrap();
    peer.write_all(&frame(b'D', &data_row(&[Some(value)])))
        .await
        .unwrap();
    peer.write_all(&frame(b'C', b"SHOW\0")).await.unwrap();
    peer.write_all(&frame(b'Z', b"I")).await.unwrap();
}

/// The answer to a simple query: its RowDescription, the rows, CommandComplete and ReadyForQuery, in one write.
fn rows_answer(columns: &[(&str, u32)], rows: &[Vec<Option<String>>], tag: &str) -> Vec<u8> {
    let mut bytes = frame(b'T', &row_description(columns));
    for row in rows {
        let values: Vec<Option<&str>> = row.iter().map(Option::as_deref).collect();
        bytes.extend(frame(b'D', &data_row(&values)));
    }
    bytes.extend(frame(b'C', format!("{tag}\0").as_bytes()));
    bytes.extend(frame(b'Z', b"I"));
    bytes
}

/// Answers one statement as `run` sends it: the prepare, then the simple query, with `rows`.
async fn answer_statement(peer: &mut DuplexStream, sql: &str, columns: &[(&str, u32)], rows: &[Vec<Option<String>>]) {
    answer_prepare(peer, columns).await;
    assert_eq!(expect_query(peer).await, sql);
    let tag = format!("SELECT {}", rows.len());
    peer.write_all(&rows_answer(columns, rows, &tag)).await.unwrap();
}

fn one_row() -> Vec<Vec<Option<String>>> {
    vec![vec![Some("1".into())]]
}

/// Opens a locked console on a fresh duplex and hands back the fake's end.
async fn opened(dial: CancelDial) -> (Arc<ConsoleConnection>, BoxFuture<'static, String>, DuplexStream) {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), dial),
        async {
            accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "locked").await;
        }
    );
    let (console, _, ended) = open.unwrap();
    (Arc::new(console), ended, peer)
}

/// Reads whatever the client still sends until it closes the connection.
async fn read_until_closed(peer: &mut DuplexStream) {
    let mut rest = [0u8; 1024];
    while peer.read(&mut rest).await.unwrap_or(0) > 0 {}
}

#[tokio::test]
async fn open_locks_the_session_and_checks_the_lock() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, startup) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()),
        async {
            let startup = accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "locked").await;
            startup
        }
    );
    assert!(startup.contains("cloudsql_session_read_only=locked"), "{startup}");
    assert!(startup.contains("Lunport Console"), "{startup}");
    assert!(startup.contains("frank@example.com"), "{startup}");
    let (_console, opened, _ended) = open.unwrap();
    assert_eq!(
        opened,
        ConsoleOpened {
            read_only: ReadOnlyMode::Locked,
            user: "frank@example.com".into(),
            server_version: "16.4".into(),
            tls: None,
        }
    );
    let json = serde_json::to_value(ConsoleOpen::Opened(opened)).unwrap();
    assert_eq!(json["kind"], "opened");
    assert_eq!(json["read_only"], "locked");
}

#[tokio::test]
async fn open_not_locked_uses_default_transaction_read_only() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, startup) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::NotLocked), unreachable_dial()),
        async {
            let startup = accept_startup(&mut peer).await;
            answer_show(&mut peer, "default_transaction_read_only", "on").await;
            startup
        }
    );
    assert!(startup.contains("default_transaction_read_only=on"), "{startup}");
    assert!(!startup.contains("cloudsql_session_read_only"), "{startup}");
    let (_console, opened, _ended) = open.unwrap();
    assert_eq!(opened.read_only, ReadOnlyMode::NotLocked);
}

#[tokio::test]
async fn a_lock_that_reads_otherwise_closes_the_session() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()),
        async {
            accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "off").await;
        }
    );
    match open {
        Err(OpenError::Failed(message)) => assert_eq!(
            message,
            "Lunport could not confirm that this session is read-only, so it closed it."
        ),
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
    read_until_closed(&mut peer).await;
}

#[tokio::test]
async fn an_unsupported_lock_is_told_apart() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()),
        async {
            read_startup(&mut peer).await;
            let refusal = error_response(
                "42704",
                "unrecognized configuration parameter \"cloudsql_session_read_only\"",
                None,
            );
            peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        }
    );
    match open {
        Err(OpenError::LockUnsupported(message)) => {
            assert!(message.contains("does not support Cloud SQL's read-only lock"), "{message}");
            let json = serde_json::to_value(ConsoleOpen::LockUnsupported { message }).unwrap();
            assert_eq!(json["kind"], "lock_unsupported");
        }
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[tokio::test]
async fn rows_come_back_in_pages_of_200() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let rows: Vec<Vec<Option<String>>> = (0..450)
        .map(|index| {
            let note = match index % 3 {
                0 => None,
                1 => Some(String::new()),
                _ => Some(format!("note {index}")),
            };
            vec![Some(index.to_string()), note]
        })
        .collect();
    let script = rows.clone();
    let fake = tokio::spawn(async move {
        answer_statement(&mut peer, "SELECT id, note FROM orders", &[("id", 23), ("note", 25)], &script).await;
        peer
    });

    let ConsoleRun::Rows { result_id, columns, row_count, truncated, first_page, .. } =
        console.run("SELECT id, note FROM orders", true).await.unwrap()
    else {
        panic!("not rows");
    };
    assert_eq!(row_count, 450);
    assert_eq!(truncated, None);
    assert_eq!(
        columns,
        vec![
            ConsoleColumn { name: "id".into(), type_name: "int4".into() },
            ConsoleColumn { name: "note".into(), type_name: "text".into() },
        ]
    );
    assert_eq!(first_page.len(), 200);
    assert_eq!(first_page[0], vec![Some("0".into()), None]);
    assert_eq!(first_page[1], vec![Some("1".into()), Some(String::new())]);
    assert_eq!(console.page(result_id, 200).unwrap().len(), 200);
    assert_eq!(console.page(result_id, 400).unwrap(), rows[400..].to_vec());
    assert!(console.page(result_id, 450).unwrap().is_empty());
    let (kept_columns, kept_rows) = console.kept(result_id).unwrap();
    assert_eq!(kept_columns, columns);
    assert_eq!(kept_rows, rows);
    fake.await.unwrap();
}

#[tokio::test]
async fn a_statement_without_rows_answers_its_tag() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[]).await;
        assert_eq!(expect_query(&mut peer).await, "SET search_path = public");
        peer.write_all(&frame(b'C', b"SET\0")).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        peer
    });
    match console.run("SET search_path = public", true).await.unwrap() {
        ConsoleRun::Done { command_tag, .. } => assert_eq!(command_tag, "SET"),
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_server_error_answers_its_sqlstate_and_position() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        let refusal = error_response("42P01", "relation \"nope\" does not exist", Some(15));
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    match console.run("SELECT * FROM nope", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, position, .. } => {
            assert_eq!(message, "relation \"nope\" does not exist");
            assert_eq!(sqlstate.as_deref(), Some("42P01"));
            assert_eq!(position, Some(15));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        console.run("SELECT 1", true).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, .. }
    ));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_result_past_the_row_limit_is_truncated_and_the_session_goes_on() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT id FROM events");
        let mut answer = frame(b'T', &row_description(&[("id", 23)]));
        for index in 0..=MAX_RESULT_ROWS {
            answer.extend(frame(b'D', &data_row(&[Some(&index.to_string())])));
        }
        peer.write_all(&answer).await.unwrap();
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        drop(cancel);
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    match console.run("SELECT id FROM events", true).await.unwrap() {
        ConsoleRun::Rows { row_count, truncated, first_page, .. } => {
            assert_eq!(row_count, 10_000);
            assert_eq!(truncated, Some(Truncation::Rows));
            assert_eq!(first_page.len(), PAGE_ROWS);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        console.run("SELECT 1", false).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, truncated: None, .. }
    ));
    fake.await.unwrap();
}

#[tokio::test]
async fn fresh_drops_earlier_results() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    let ConsoleRun::Rows { result_id: first, .. } = console.run("SELECT 1", true).await.unwrap() else {
        panic!("not rows");
    };
    let ConsoleRun::Rows { result_id: second, .. } = console.run("SELECT 1", true).await.unwrap() else {
        panic!("not rows");
    };
    assert_eq!(
        console.page(first, 0).unwrap_err(),
        "This result is no longer kept. Run the statement again."
    );
    assert_eq!(console.page(second, 0).unwrap(), one_row());
    fake.await.unwrap();
}

#[tokio::test]
async fn refreshing_or_discarding_a_document_only_releases_its_results() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        for _ in 0..5 {
            answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        }
        peer
    });
    let mut ids = Vec::new();
    for (document, fresh) in [(Some("query"), true), (Some("query"), false), (Some("table"), true), (None, true), (Some("query"), true)] {
        let ConsoleRun::Rows { result_id, .. } = console.run_for_document("SELECT 1", fresh, document).await.unwrap() else {
            panic!("not rows");
        };
        ids.push(result_id);
        if ids.len() == 3 {
            assert_eq!(console.page(ids[0], 0).unwrap(), one_row());
            assert_eq!(console.page(ids[1], 0).unwrap(), one_row());
        }
    }

    let [first, second, table, default, latest] = ids[..] else {
        panic!("expected five results");
    };
    assert_eq!(console.page(first, 0).unwrap_err(), RESULT_GONE);
    assert_eq!(console.page(second, 0).unwrap_err(), RESULT_GONE);
    assert_eq!(console.page(table, 0).unwrap(), one_row());
    assert_eq!(console.page(default, 0).unwrap(), one_row());
    assert_eq!(console.page(latest, 0).unwrap(), one_row());
    let row_bytes = CELL_OVERHEAD + 1;
    assert_eq!(console.inner.results.lock().unwrap().bytes, 3 * row_bytes);

    // A document nothing was kept for releases nothing.
    console.discard_document(Some("unknown"));
    assert_eq!(console.inner.results.lock().unwrap().bytes, 3 * row_bytes);

    console.discard_document(Some("table"));
    console.discard_document(Some("table"));
    assert_eq!(console.page(table, 0).unwrap_err(), RESULT_GONE);
    assert_eq!(console.kept(latest).unwrap().1, one_row());
    assert_eq!(console.page(default, 0).unwrap(), one_row());
    assert_eq!(console.inner.results.lock().unwrap().bytes, 2 * row_bytes);

    // The default document is a document of its own: discarding it leaves the named ones.
    console.discard_document(None);
    console.discard_document(None);
    assert_eq!(console.page(default, 0).unwrap_err(), RESULT_GONE);
    assert_eq!(console.page(latest, 0).unwrap(), one_row());
    assert_eq!(console.inner.results.lock().unwrap().bytes, row_bytes);
    fake.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_late_cancel_never_reaches_the_next_statement() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let (running_tx, running_rx) = oneshot::channel();
    let (cancel_read_tx, cancel_read_rx) = oneshot::channel();
    let (closed_tx, mut closed_rx) = oneshot::channel();
    let cancel_side = tokio::spawn(async move {
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        cancel_read_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        closed_tx.send(()).unwrap();
        drop(cancel);
    });
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT 1");
        running_tx.send(()).unwrap();
        cancel_read_rx.await.unwrap();
        // The statement ends on its own after the cancel request was sent.
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1"))
            .await
            .unwrap();
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert!(
            closed_rx.try_recv().is_ok(),
            "the next statement went out while the cancel connection was still open"
        );
        assert_eq!(expect_query(&mut peer).await, "SELECT 2");
        peer.write_all(&rows_answer(&[("?column?", 23)], &[vec![Some("2".into())]], "SELECT 1"))
            .await
            .unwrap();
        peer
    });

    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    assert!(matches!(
        console.run("SELECT 2", true).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, .. }
    ));
    cancel_side.await.unwrap();
    fake.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cancel_that_does_not_stop_ends_the_session() {
    let (dial, mut dials) = cancel_line();
    let (console, ended, mut peer) = opened(dial).await;
    let (running_tx, running_rx) = oneshot::channel();
    let cancel_side = tokio::spawn(async move {
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
    });
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT pg_sleep(600)");
        running_tx.send(()).unwrap();
        // The statement never stops; the fake answers nothing more.
        read_until_closed(&mut peer).await;
    });

    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT pg_sleep(600)", true).await }
    });
    running_rx.await.unwrap();
    let sent = tokio::time::Instant::now();
    console.cancel().await.unwrap();
    let stop = "The query did not stop after Cancel, so Lunport closed the connection. Reconnect to go on.";
    assert_eq!(running.await.unwrap().unwrap_err(), stop);
    assert!(sent.elapsed() >= CANCEL_WITHIN);
    assert_eq!(ended.await, stop);
    assert_eq!(
        console.run("SELECT 1", true).await.unwrap_err(),
        "The connection ended. Reconnect to go on."
    );
    cancel_side.await.unwrap();
    fake.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cancel_that_cannot_be_dialed_keeps_the_session() {
    let (console, ended, mut peer) = opened(unreachable_dial()).await;
    let (running_tx, running_rx) = oneshot::channel();
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT 1");
        running_tx.send(()).unwrap();
        finish_rx.await.unwrap();
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1"))
            .await
            .unwrap();
        answer_statement(&mut peer, "SELECT 2", &[("?column?", 23)], &one_row()).await;
        peer
    });

    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    running_rx.await.unwrap();
    assert_eq!(
        console.cancel().await.unwrap_err(),
        "Lunport could not reach Cloud SQL to cancel the query. It goes on running; close the tab to end the session."
    );
    // No cancel request went out, so no Cancel bound runs: the statement may take longer than it.
    tokio::time::advance(CANCEL_WITHIN + Duration::from_secs(1)).await;
    assert!(!running.is_finished(), "the statement ended before its answer");
    finish_tx.send(()).unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    assert!(matches!(
        console.run("SELECT 2", true).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, .. }
    ));
    assert!(ended.now_or_never().is_none(), "the session ended");
    fake.await.unwrap();
}

#[tokio::test]
async fn a_run_waits_for_a_catalog_read() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let (reading_tx, reading_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let catalog = "SELECT nspname FROM pg_catalog.pg_namespace";
    let fake = tokio::spawn(async move {
        assert_eq!(expect_query(&mut peer).await, catalog);
        reading_tx.send(()).unwrap();
        release_rx.await.unwrap();
        assert!(
            read_frame(&mut peer).now_or_never().is_none(),
            "the run's statement went out during the catalog read"
        );
        peer.write_all(&rows_answer(&[("nspname", 25)], &[vec![Some("public".into())]], "SELECT 1"))
            .await
            .unwrap();
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });

    let reading = tokio::spawn({
        let console = console.clone();
        async move { console.read_rows(catalog).await }
    });
    reading_rx.await.unwrap();
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!running.is_finished(), "the run did not wait for the catalog read");
    release_tx.send(()).unwrap();
    assert_eq!(reading.await.unwrap().unwrap(), vec![vec![Some("public".to_string())]]);
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_dropped_connection_ends_the_session() {
    let (console, ended, peer) = opened(unreachable_dial()).await;
    drop(peer);
    let message = ended.await;
    assert_eq!(message, "The connection ended.");
    let json = serde_json::to_value(ConsoleEvent::Ended { message }).unwrap();
    assert_eq!(json["kind"], "ended");
    assert_eq!(
        console.run("SELECT 1", true).await.unwrap_err(),
        "The connection ended. Reconnect to go on."
    );
}

#[tokio::test]
async fn an_answer_past_the_read_limit_ends_the_session() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open_with_budget(
            Box::new(client),
            login(ReadOnlyMode::Locked),
            unreachable_dial(),
            64 * 1024,
        ),
        async {
            accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "locked").await;
        }
    );
    let (console, _opened, ended) = open.unwrap();
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("payload", 25)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT payload FROM events");
        let wide = "x".repeat(1024);
        let rows: Vec<Vec<Option<String>>> = (0..200).map(|_| vec![Some(wide.clone())]).collect();
        // Lunport closes the connection part way through, so the write may fail.
        let _ = peer.write_all(&rows_answer(&[("payload", 25)], &rows, "SELECT 200")).await;
        read_until_closed(&mut peer).await;
    });
    let limit = "The answer was larger than 96 MiB, so Lunport closed the connection. Add a LIMIT and reconnect.";
    assert_eq!(console.run("SELECT payload FROM events", true).await.unwrap_err(), limit);
    assert_eq!(ended.await, limit);
    assert_eq!(
        console.run("SELECT 1", true).await.unwrap_err(),
        "The connection ended. Reconnect to go on."
    );
    fake.await.unwrap();
}

#[tokio::test]
async fn a_second_run_while_one_runs_is_refused() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let (running_tx, running_rx) = oneshot::channel();
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT 1");
        running_tx.send(()).unwrap();
        finish_rx.await.unwrap();
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1"))
            .await
            .unwrap();
        peer
    });

    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    running_rx.await.unwrap();
    assert_eq!(
        console.run("SELECT 2", false).await.unwrap_err(),
        "A statement is still running. Cancel it or wait for it."
    );
    finish_tx.send(()).unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    fake.await.unwrap();
}

/// An ErrorResponse with severity FATAL, as a server sends before it closes a session.
fn fatal_response(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (code, text) in [(b'S', "FATAL"), (b'V', "FATAL"), (b'C', sqlstate), (b'M', message)] {
        body.push(code);
        body.extend_from_slice(text.as_bytes());
        body.push(0);
    }
    body.push(0);
    body
}

#[tokio::test]
async fn a_server_fatal_while_idle_ends_the_session_with_its_message() {
    let (console, ended, mut peer) = opened(unreachable_dial()).await;
    let fatal = fatal_response("57P05", "terminating connection due to idle-session timeout");
    peer.write_all(&frame(b'E', &fatal)).await.unwrap();
    drop(peer);
    assert_eq!(
        ended.await,
        "The connection ended: terminating connection due to idle-session timeout."
    );
    assert_eq!(
        console.run("SELECT 1", true).await.unwrap_err(),
        "The connection ended. Reconnect to go on."
    );
}

#[tokio::test]
async fn a_cancel_during_the_rows_answers_canceled() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT id FROM events");
        let mut answer = frame(b'T', &row_description(&[("id", 23)]));
        answer.extend(frame(b'D', &data_row(&[Some("1")])));
        peer.write_all(&answer).await.unwrap();
        running_tx.send(()).unwrap();
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        drop(cancel);
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        peer
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT id FROM events", true).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_cancel_during_the_prepare_answers_canceled() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let (preparing_tx, preparing_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        // Parse waits, as it does on a lock, until the cancel request arrives.
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        preparing_tx.send(()).unwrap();
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        drop(cancel);
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        peer
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT id FROM orders", true).await }
    });
    preparing_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_cancel_the_person_did_not_send_answers_failed() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT pg_sleep(600)");
        let timeout = error_response("57014", "canceling statement due to statement timeout", None);
        peer.write_all(&frame(b'E', &timeout)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        peer
    });
    match console.run("SELECT pg_sleep(600)", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "canceling statement due to statement timeout");
            assert_eq!(sqlstate.as_deref(), Some("57014"));
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_cancel_while_the_run_waits_for_a_catalog_read_cancels_the_run_only() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let (reading_tx, reading_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let catalog = "SELECT nspname FROM pg_catalog.pg_namespace";
    let fake = tokio::spawn(async move {
        assert_eq!(expect_query(&mut peer).await, catalog);
        reading_tx.send(()).unwrap();
        release_rx.await.unwrap();
        peer.write_all(&rows_answer(&[("nspname", 25)], &[vec![Some("public".into())]], "SELECT 1"))
            .await
            .unwrap();
        peer
    });

    let reading = tokio::spawn({
        let console = console.clone();
        async move { console.read_rows(catalog).await }
    });
    reading_rx.await.unwrap();
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    console.cancel().await.unwrap();
    assert!(dials.try_recv().is_err(), "the cancel reached the catalog read");
    release_tx.send(()).unwrap();
    assert_eq!(reading.await.unwrap().unwrap(), vec![vec![Some("public".to_string())]]);
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    let mut peer = fake.await.unwrap();
    assert!(
        read_frame(&mut peer).now_or_never().is_none(),
        "the canceled statement went out"
    );
}

#[tokio::test]
async fn a_cancel_while_the_run_waits_for_a_cancel_to_close_cancels_the_run() {
    let (dial, mut dials) = cancel_line();
    let (console, _ended, mut peer) = opened(dial).await;
    let (running_tx, running_rx) = oneshot::channel();
    let (cancel_read_tx, cancel_read_rx) = oneshot::channel();
    let (close_tx, close_rx) = oneshot::channel::<()>();
    let cancel_side = tokio::spawn(async move {
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        cancel_read_tx.send(()).unwrap();
        close_rx.await.unwrap();
        drop(cancel);
        assert!(dials.try_recv().is_err(), "a second cancel was dialled");
    });
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT 1");
        running_tx.send(()).unwrap();
        cancel_read_rx.await.unwrap();
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1"))
            .await
            .unwrap();
        peer
    });

    let first = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(first.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    let second = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 2", true).await }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!second.is_finished(), "the run did not wait for the cancel connection to close");
    console.cancel().await.unwrap();
    close_tx.send(()).unwrap();
    assert!(matches!(second.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    cancel_side.await.unwrap();
    let mut peer = fake.await.unwrap();
    assert!(
        read_frame(&mut peer).now_or_never().is_none(),
        "the canceled statement went out"
    );
}

#[tokio::test(start_paused = true)]
async fn a_cancel_request_that_cannot_be_sent_keeps_the_session() {
    // The cancel connection takes one byte and then nothing more: the request never gets out.
    let (held_tx, held_rx) = oneshot::channel();
    let held = Arc::new(Mutex::new(Some(held_tx)));
    let dial: CancelDial = Arc::new(move || {
        let (client, server) = tokio::io::duplex(1);
        if let Some(held) = held.lock().unwrap().take() {
            let _ = held.send(server);
        }
        async move { Ok(Box::new(client) as BoxStream) }.boxed()
    });
    let (console, _ended, mut peer) = opened(dial).await;
    let (running_tx, running_rx) = oneshot::channel();
    let (answer_tx, answer_rx) = oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, "SELECT pg_sleep(5)");
        running_tx.send(()).unwrap();
        answer_rx.await.unwrap();
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1")).await.unwrap();
        peer
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT pg_sleep(5)", true).await }
    });
    running_rx.await.unwrap();
    let asked = tokio::time::Instant::now();
    assert_eq!(console.cancel().await.unwrap_err(), CANCEL_UNREACHABLE);
    assert!(asked.elapsed() >= CANCEL_WITHIN, "it gave up only after its bound");
    let _server_end = held_rx.await.unwrap();
    // The statement goes on and its answer comes back as rows: the session was not ended.
    answer_tx.send(()).unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Rows { row_count: 1, .. }));
    drop(fake.await.unwrap());
}

// ---- The cancel dial of an app's console ----

/// A connect that answers no material the first `without` times, then a stream.
fn connects(without: usize) -> (Arc<dyn Fn() -> Dialling + Send + Sync>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let connect = Arc::new(move || {
        let call = counted.fetch_add(1, Ordering::SeqCst);
        if call < without {
            return Dialling { material: None, stream: async { Err(io::Error::new(io::ErrorKind::NotFound, "no certificate")) }.boxed() };
        }
        let (client, _server) = tokio::io::duplex(64);
        Dialling { material: Some(1), stream: async move { Ok(Box::new(client) as BoxStream) }.boxed() }
    });
    (connect, calls)
}

#[tokio::test]
async fn a_cancel_dial_without_material_refreshes_it_and_dials_again() {
    let (connect, calls) = connects(1);
    let refreshed = Arc::new(AtomicUsize::new(0));
    let counted = refreshed.clone();
    let dial = dial_for_cancel(connect, Arc::new(move |_: &CancelToken| {
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }), CANCEL_WITHIN);
    assert!(dial().await.is_ok());
    assert_eq!((calls.load(Ordering::SeqCst), refreshed.load(Ordering::SeqCst)), (2, 1));
    // With material kept, nothing is refreshed.
    assert!(dial().await.is_ok());
    assert_eq!((calls.load(Ordering::SeqCst), refreshed.load(Ordering::SeqCst)), (3, 1));
}

#[tokio::test]
async fn a_cancel_dial_that_cannot_refresh_fails() {
    let (connect, calls) = connects(usize::MAX);
    let dial = dial_for_cancel(connect, Arc::new(|_: &CancelToken| Err(NotReady::Refused("A grant is needed.".into()))), CANCEL_WITHIN);
    assert!(dial().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1, "nothing was dialled again");
}

#[tokio::test]
async fn a_cancel_dial_gives_up_within_its_bound_and_stops_the_refresh() {
    let (connect, _calls) = connects(usize::MAX);
    let stopped = Arc::new(AtomicBool::new(false));
    let seen = stopped.clone();
    // A refresh that waits behind a grant window another connection opened, until it is cancelled.
    let dial = dial_for_cancel(connect, Arc::new(move |cancel: &CancelToken| {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !cancel.is_cancelled() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
        seen.store(cancel.is_cancelled(), Ordering::SeqCst);
        Err(NotReady::Failed("cancelled".into()))
    }), Duration::from_millis(100));
    let started = std::time::Instant::now();
    let error = dial().await.err().expect("it gave up");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    let end = std::time::Instant::now() + Duration::from_secs(2);
    while !stopped.load(Ordering::SeqCst) && std::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(stopped.load(Ordering::SeqCst), "the refresh was cancelled");
}

// ---- The app's console sessions ----

const CLOSED_SENTENCE: &str = "This console is closed. Open it again from Databases.";
const LIMIT_SENTENCE: &str = "Close a tab before opening another (maximum 8).";

/// An upstream that dials nothing and records the databases it was told to release.
#[derive(Default)]
struct Releases(Mutex<Vec<String>>);

impl Releases {
    fn released(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Upstream for Releases {
    fn prepare(&self, _: &crate::sync::databases::SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
        Err(NotReady::Failed("No preparation is scripted.".into()))
    }

    fn connect(&self, _: &str, _: Option<u64>) -> Dialling {
        Dialling { material: None, stream: async { Err(io::Error::other("No dial is scripted.")) }.boxed() }
    }

    fn forget(&self, _: &str, _: u64) {}

    fn release(&self, db_id: &str) {
        self.0.lock().unwrap().push(db_id.to_string());
    }
}

/// An open session of the database `db-orders`, on a fresh fake, whose route `releases` records.
async fn session(releases: &Arc<Releases>) -> (Arc<ConsoleSession>, DuplexStream) {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()),
        async {
            accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "locked").await;
        }
    );
    let (connection, _, _) = open.unwrap();
    let upstream: Arc<dyn Upstream> = releases.clone();
    (Arc::new(ConsoleSession::new(connection, upstream, "db-orders".into())), peer)
}

#[tokio::test]
async fn closing_an_opening_session_cancels_it() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (ticket, cancel) = consoles.begin("t1").unwrap();
    assert!(!cancel.is_cancelled());
    consoles.close("t1");
    assert!(cancel.is_cancelled(), "the open was cancelled");
    // Its open finishes late: the session is not kept, and its route is released.
    let (late, _peer) = session(&releases).await;
    assert!(!consoles.finish("t1", ticket, late));
    assert_eq!(consoles.get("t1").err().as_deref(), Some(CLOSED_SENTENCE));
    assert_eq!(releases.released(), vec!["db-orders".to_string()]);
}

#[tokio::test]
async fn an_open_after_close_all_is_dropped() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (open_ticket, _) = consoles.begin("t1").unwrap();
    let (open, _open_peer) = session(&releases).await;
    assert!(consoles.finish("t1", open_ticket, open));
    let (ticket, cancel) = consoles.begin("t2").unwrap();
    consoles.close_all();
    assert!(cancel.is_cancelled());
    assert_eq!(releases.released().len(), 1, "the open session was dropped");
    let (late, _peer) = session(&releases).await;
    assert!(!consoles.finish("t2", ticket, late));
    assert_eq!(consoles.get("t2").err().as_deref(), Some(CLOSED_SENTENCE));
    assert_eq!(consoles.get("t1").err().as_deref(), Some(CLOSED_SENTENCE));
    assert_eq!(releases.released().len(), 2);
}

#[tokio::test]
async fn a_ninth_session_is_refused() {
    let consoles = Consoles::default();
    let tickets: Vec<Ticket> = (1..=8).map(|n| consoles.begin(&format!("t{n}")).unwrap().0).collect();
    assert_eq!(consoles.begin("t9").err().as_deref(), Some(LIMIT_SENTENCE));
    // A tab that opens again counts once.
    assert!(consoles.begin("t1").is_ok());
    // A failed open frees its place; a stale ticket frees nothing.
    consoles.abandon("t1", tickets[0]);
    assert_eq!(consoles.begin("t9").err().as_deref(), Some(LIMIT_SENTENCE));
    consoles.abandon("t2", tickets[1]);
    assert!(consoles.begin("t9").is_ok());
}

#[tokio::test]
async fn a_reopened_id_ignores_the_first_open() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (first, _) = consoles.begin("t1").unwrap();
    consoles.close("t1");
    let (second, _) = consoles.begin("t1").unwrap();
    assert_ne!(first, second);
    let (s1, _peer1) = session(&releases).await;
    let (s2, _peer2) = session(&releases).await;
    assert!(!consoles.finish("t1", first, s1));
    assert!(consoles.finish("t1", second, s2.clone()));
    assert!(Arc::ptr_eq(&consoles.get("t1").unwrap(), &s2));
    // The same holds without a close in between, as React StrictMode opens a tab twice.
    let (third, _) = consoles.begin("t2").unwrap();
    let (fourth, _) = consoles.begin("t2").unwrap();
    let (s3, _peer3) = session(&releases).await;
    let (s4, _peer4) = session(&releases).await;
    assert!(!consoles.finish("t2", third, s3));
    assert!(consoles.finish("t2", fourth, s4.clone()));
    assert!(Arc::ptr_eq(&consoles.get("t2").unwrap(), &s4));
}

#[tokio::test]
async fn closing_a_session_releases_its_route() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (ticket, _) = consoles.begin("t1").unwrap();
    let (open, _peer) = session(&releases).await;
    assert!(consoles.finish("t1", ticket, open));
    assert!(consoles.get("t1").is_ok());
    assert!(releases.released().is_empty());
    consoles.close("t1");
    assert_eq!(releases.released(), vec!["db-orders".to_string()]);
    assert_eq!(consoles.get("t1").err().as_deref(), Some(CLOSED_SENTENCE));
    consoles.close("t1");
    consoles.close_all();
    assert_eq!(releases.released().len(), 1, "released once");
}

/// Answers the prepare of `sql` and takes its query, tells `running`, then never answers it, as a statement that runs long.
fn never_answers(mut peer: DuplexStream, sql: &'static str, running: oneshot::Sender<()>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query(&mut peer).await, sql);
        running.send(()).unwrap();
        read_until_closed(&mut peer).await;
    })
}

#[tokio::test]
async fn closing_a_tab_ends_its_running_statement() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (ticket, _) = consoles.begin("t1").unwrap();
    let (open, peer) = session(&releases).await;
    assert!(consoles.finish("t1", ticket, open));
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT pg_sleep(600)", running_tx);
    // The run holds the session, as the run command does while it awaits.
    let held = consoles.get("t1").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT pg_sleep(600)", true).await });
    running_rx.await.unwrap();
    consoles.close("t1");
    assert_eq!(releases.released(), vec!["db-orders".to_string()], "the route was released at once");
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
    assert_eq!(releases.released().len(), 1, "and only once");
}

#[tokio::test]
async fn close_all_ends_running_statements() {
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (ticket, _) = consoles.begin("t1").unwrap();
    let (open, peer) = session(&releases).await;
    assert!(consoles.finish("t1", ticket, open));
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT pg_sleep(600)", running_tx);
    let held = consoles.get("t1").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT pg_sleep(600)", true).await });
    running_rx.await.unwrap();
    consoles.close_all();
    assert_eq!(releases.released(), vec!["db-orders".to_string()]);
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
    // A tab opened again replaces its session, which ends the same way.
    let (first, _) = consoles.begin("t2").unwrap();
    let (open, peer) = session(&releases).await;
    assert!(consoles.finish("t2", first, open));
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT 1", running_tx);
    let held = consoles.get("t2").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT 1", true).await });
    running_rx.await.unwrap();
    consoles.begin("t2").unwrap();
    assert_eq!(releases.released().len(), 2);
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
}

/// How the cancel dial of a `KeptMaterial` upstream goes once its path is still open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CancelPath {
    /// The dial reaches the instance and hands the test its server end.
    Answers,
    /// The dial fails.
    Fails,
    /// The dial never completes.
    Hangs,
}

/// An upstream that keeps material for the database and reaches it as a host route does: `connect` answers at once, but the stream is
/// dialled only when it is first polled, through a path that `release` closes. A dial polled after the release fails. The log records the
/// connects, the dials and the releases in the order they came.
struct KeptMaterial {
    log: Mutex<Vec<&'static str>>,
    path_open: Arc<AtomicBool>,
    cancel_path: CancelPath,
    dials: mpsc::UnboundedSender<DuplexStream>,
}

impl KeptMaterial {
    fn new() -> (Arc<KeptMaterial>, mpsc::UnboundedReceiver<DuplexStream>) {
        Self::with(CancelPath::Answers)
    }

    fn with(cancel_path: CancelPath) -> (Arc<KeptMaterial>, mpsc::UnboundedReceiver<DuplexStream>) {
        let (dials, receiver) = mpsc::unbounded_channel();
        let upstream = KeptMaterial { log: Mutex::new(Vec::new()), path_open: Arc::new(AtomicBool::new(true)), cancel_path, dials };
        (Arc::new(upstream), receiver)
    }

    fn log(&self) -> Vec<&'static str> {
        self.log.lock().unwrap().clone()
    }

    fn releases(&self) -> usize {
        self.log().iter().filter(|entry| **entry == "release").count()
    }

    /// Waits up to `within` for the route to be released.
    async fn released_within(&self, within: Duration) {
        let end = tokio::time::Instant::now() + within;
        while self.releases() == 0 && tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl Upstream for Arc<KeptMaterial> {
    fn prepare(&self, _: &crate::sync::databases::SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
        Err(NotReady::Failed("No preparation is scripted.".into()))
    }

    fn connect(&self, _: &str, material: Option<u64>) -> Dialling {
        assert_eq!(material, None, "a cancel request names no material");
        self.log.lock().unwrap().push("connect");
        let upstream = self.clone();
        let stream = async move {
            if !upstream.path_open.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "the path through the host is closed"));
            }
            upstream.log.lock().unwrap().push("dial");
            match upstream.cancel_path {
                CancelPath::Answers => {
                    let (client, server) = tokio::io::duplex(1024);
                    let _ = upstream.dials.send(server);
                    Ok(Box::new(client) as BoxStream)
                }
                CancelPath::Fails => Err(io::Error::other("the instance refused the cancel connection")),
                CancelPath::Hangs => std::future::pending().await,
            }
        };
        Dialling { material: Some(1), stream: stream.boxed() }
    }

    fn forget(&self, _: &str, _: u64) {}

    fn release(&self, _: &str) {
        self.path_open.store(false, Ordering::SeqCst);
        self.log.lock().unwrap().push("release");
    }
}

/// An open session of `db-orders` installed as the tab `t1`, on a fresh fake, whose route `upstream` keeps. Its own cancel dial reaches
/// nothing: only the close path's dial can send a cancel request.
async fn installed(consoles: &Consoles, upstream: &Arc<KeptMaterial>) -> DuplexStream {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(
        ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()),
        async {
            accept_startup(&mut peer).await;
            answer_show(&mut peer, "cloudsql_session_read_only", "locked").await;
        }
    );
    let (connection, _, _) = open.unwrap();
    let shared: Arc<dyn Upstream> = Arc::new(upstream.clone());
    let (ticket, _) = consoles.begin("t1").unwrap();
    assert!(consoles.finish("t1", ticket, Arc::new(ConsoleSession::new(connection, shared, "db-orders".into()))));
    peer
}

/// Closes the tab `t1` while its statement runs, with `close` (or `close_all`), and checks a cancel request for the session went out on
/// a dial made before the route was released.
async fn closing_while_running_cancels(close_all: bool) {
    let consoles = Consoles::default();
    let (upstream, mut dials) = KeptMaterial::new();
    let peer = installed(&consoles, &upstream).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT pg_sleep(600)", running_tx);
    let held = consoles.get("t1").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT pg_sleep(600)", true).await });
    running_rx.await.unwrap();
    if close_all {
        consoles.close_all();
    } else {
        consoles.close("t1");
    }
    let mut cancel = tokio::time::timeout(Duration::from_secs(5), dials.recv())
        .await
        .expect("the cancel was dialled through the path before it closed")
        .unwrap();
    let request = tokio::time::timeout(Duration::from_secs(5), read_cancel_request(&mut cancel)).await.unwrap();
    assert_eq!(request, (7, 11));
    upstream.released_within(Duration::from_secs(5)).await;
    assert_eq!(upstream.log(), vec!["connect", "dial", "release"], "the route was released once, after the cancel");
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
    // A later close or drop releases nothing more.
    consoles.close("t1");
    consoles.close_all();
    assert_eq!(upstream.releases(), 1);
}

/// Closes the tab `t1` while its statement runs, through a path whose cancel dial goes as `cancel_path` says, and checks the route is
/// released exactly once all the same, within `within`.
async fn closing_while_running_releases_once(cancel_path: CancelPath, within: Duration) {
    let consoles = Consoles::default();
    let (upstream, _dials) = KeptMaterial::with(cancel_path);
    let peer = installed(&consoles, &upstream).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT pg_sleep(600)", running_tx);
    let held = consoles.get("t1").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT pg_sleep(600)", true).await });
    running_rx.await.unwrap();
    consoles.close("t1");
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
    upstream.released_within(within).await;
    assert_eq!(upstream.log(), vec!["connect", "dial", "release"]);
    consoles.close_all();
    assert_eq!(upstream.releases(), 1);
}

#[tokio::test]
async fn a_close_cancel_whose_dial_fails_still_releases_the_route_once() {
    closing_while_running_releases_once(CancelPath::Fails, Duration::from_secs(5)).await;
}

#[tokio::test]
async fn a_close_cancel_whose_dial_hangs_releases_the_route_once_after_its_bound() {
    closing_while_running_releases_once(CancelPath::Hangs, CANCEL_WITHIN + Duration::from_secs(5)).await;
}

#[tokio::test]
async fn closing_a_tab_while_its_statement_runs_sends_a_cancel_request() {
    closing_while_running_cancels(false).await;
}

#[tokio::test]
async fn close_all_while_a_statement_runs_sends_a_cancel_request() {
    closing_while_running_cancels(true).await;
}

#[tokio::test]
async fn closing_an_idle_tab_sends_no_cancel_request() {
    for close_all in [false, true] {
        let consoles = Consoles::default();
        let (upstream, mut dials) = KeptMaterial::new();
        let _peer = installed(&consoles, &upstream).await;
        if close_all {
            consoles.close_all();
        } else {
            consoles.close("t1");
        }
        assert_eq!(upstream.log(), vec!["release"], "the route was released at once");
        assert!(dials.try_recv().is_err(), "a cancel was dialled");
    }
}

#[tokio::test]
async fn closing_a_tab_without_kept_material_dials_nothing_more() {
    // `Releases` keeps no material: the close path neither refreshes it nor sends anything.
    let consoles = Consoles::default();
    let releases = Arc::new(Releases::default());
    let (ticket, _) = consoles.begin("t1").unwrap();
    let (open, peer) = session(&releases).await;
    assert!(consoles.finish("t1", ticket, open));
    let (running_tx, running_rx) = oneshot::channel();
    let fake = never_answers(peer, "SELECT pg_sleep(600)", running_tx);
    let held = consoles.get("t1").unwrap();
    let running = tokio::spawn(async move { held.connection.run("SELECT pg_sleep(600)", true).await });
    running_rx.await.unwrap();
    consoles.close("t1");
    assert_eq!(releases.released(), vec!["db-orders".to_string()]);
    assert_eq!(running.await.unwrap().unwrap_err(), "The connection ended. Reconnect to go on.");
    fake.await.unwrap();
}

// ---- The byte limits of kept results ----

/// The length of a wide value: one row of it costs `WIDE + CELL_OVERHEAD` of a result's room.
const WIDE: usize = 1024 * 1024;

/// Answers one statement as `run` sends it with `rows` rows of one `width`-byte value each, written row by row, then its tag.
async fn answer_wide(peer: &mut DuplexStream, sql: &str, rows: usize, width: usize) {
    answer_prepare(peer, &[("payload", 25)]).await;
    assert_eq!(expect_query(peer).await, sql);
    peer.write_all(&frame(b'T', &row_description(&[("payload", 25)]))).await.unwrap();
    let row = frame(b'D', &data_row(&[Some(&"x".repeat(width))]));
    for _ in 0..rows {
        peer.write_all(&row).await.unwrap();
    }
    peer.write_all(&frame(b'C', format!("SELECT {rows}\0").as_bytes())).await.unwrap();
    peer.write_all(&frame(b'Z', b"I")).await.unwrap();
}

#[tokio::test]
async fn a_result_past_the_byte_room_keeps_the_rows_that_fit_and_the_session_goes_on() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fits = MAX_RESULT_BYTES / (WIDE + CELL_OVERHEAD);
    let fake = tokio::spawn(async move {
        answer_wide(&mut peer, "SELECT payload FROM events", fits + 2, WIDE).await;
        // One value wider than the whole room: nothing of it is kept.
        answer_wide(&mut peer, "SELECT payload FROM archive", 1, MAX_RESULT_BYTES + 1).await;
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    match console.run("SELECT payload FROM events", true).await.unwrap() {
        ConsoleRun::Rows { result_id, row_count, truncated, .. } => {
            assert_eq!(row_count as usize, fits);
            assert_eq!(truncated, Some(Truncation::Bytes));
            assert_eq!(console.kept(result_id).unwrap().1.len(), fits);
        }
        other => panic!("{other:?}"),
    }
    match console.run("SELECT payload FROM archive", true).await.unwrap() {
        ConsoleRun::Rows { row_count, truncated, first_page, .. } => {
            assert_eq!(row_count, 0);
            assert_eq!(truncated, Some(Truncation::Bytes));
            assert!(first_page.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        console.run("SELECT 1", true).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, truncated: None, .. }
    ));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_later_result_gets_what_is_left_of_the_session_room() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let row = WIDE + CELL_OVERHEAD;
    // Each earlier result keeps all its rows and stays under one result's room.
    let each = MAX_RESULT_BYTES / row;
    let earlier = MAX_KEPT_BYTES / (each * row);
    let left = MAX_KEPT_BYTES - earlier * each * row;
    let fits = left.min(MAX_RESULT_BYTES) / row;
    assert!(fits < each, "the session room must cut the last result shorter than one result's room does");
    let fake = tokio::spawn(async move {
        for _ in 0..earlier {
            answer_wide(&mut peer, "SELECT payload FROM events", each, WIDE).await;
        }
        answer_wide(&mut peer, "SELECT payload FROM archive", each, WIDE).await;
        peer
    });
    for index in 0..earlier {
        match console.run("SELECT payload FROM events", index == 0).await.unwrap() {
            ConsoleRun::Rows { row_count, truncated, .. } => {
                assert_eq!(row_count as usize, each);
                assert_eq!(truncated, None);
            }
            other => panic!("{other:?}"),
        }
    }
    match console.run("SELECT payload FROM archive", false).await.unwrap() {
        ConsoleRun::Rows { row_count, truncated, .. } => {
            assert_eq!(row_count as usize, fits);
            assert_eq!(truncated, Some(Truncation::Kept), "cut short by the room the session's kept results leave");
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn documents_share_the_session_result_room() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let row = WIDE + CELL_OVERHEAD;
    // Each document keeps one result that keeps all its rows; together they leave less than one result's room.
    let each = MAX_RESULT_BYTES / row;
    let earlier = MAX_KEPT_BYTES / (each * row);
    let left = MAX_KEPT_BYTES - earlier * each * row;
    let fits = left.min(MAX_RESULT_BYTES) / row;
    assert!(fits < each, "the session room must cut the last result shorter than one result's room does");
    let fake = tokio::spawn(async move {
        for _ in 0..earlier {
            answer_wide(&mut peer, "SELECT payload FROM events", each, WIDE).await;
        }
        answer_wide(&mut peer, "SELECT payload FROM archive", each, WIDE).await;
        peer
    });
    for index in 0..earlier {
        let document = format!("events-{index}");
        match console.run_for_document("SELECT payload FROM events", true, Some(&document)).await.unwrap() {
            ConsoleRun::Rows { row_count, truncated, .. } => {
                assert_eq!(row_count as usize, each);
                assert_eq!(truncated, None);
            }
            other => panic!("{other:?}"),
        }
    }
    match console.run_for_document("SELECT payload FROM archive", true, Some("archive")).await.unwrap() {
        ConsoleRun::Rows { row_count, truncated, .. } => {
            assert_eq!(row_count as usize, fits);
            assert_eq!(truncated, Some(Truncation::Kept), "cut short by the room the session's kept results leave");
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

// ---- COPY through the client ----

const NO_COPY: &str = "The console cannot run COPY with STDIN or STDOUT. Use the local port and psql for that.";

#[tokio::test]
async fn copy_with_stdout_or_stdin_is_refused_and_the_session_goes_on() {
    let (console, ended, mut peer) = opened(unreachable_dial()).await;
    // Nothing of the refused statements goes out: the first frames the server sees are the next statement's.
    let fake = tokio::spawn(async move {
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    for sql in ["COPY t TO STDOUT", "/* load */ copy orders (id, note) from stdin with (format csv)", "COPY (SELECT 1) TO STDOUT WITH CSV"] {
        match console.run(sql, true).await.unwrap() {
            ConsoleRun::Failed { message, sqlstate, position, .. } => {
                assert_eq!(message, NO_COPY, "{sql}");
                assert_eq!((sqlstate, position), (None, None), "{sql}");
            }
            other => panic!("{sql}: {other:?}"),
        }
    }
    assert!(matches!(
        console.run("SELECT 1", true).await.unwrap(),
        ConsoleRun::Rows { row_count: 1, .. }
    ));
    assert!(ended.now_or_never().is_none(), "the session ended");
    fake.await.unwrap();
}

#[tokio::test]
async fn copy_to_a_file_goes_to_the_server() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let sql = "COPY orders TO '/var/lib/postgresql/orders.csv'";
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[]).await;
        assert_eq!(expect_query(&mut peer).await, sql);
        let refusal = error_response("42501", "permission denied to COPY to a file", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        peer
    });
    match console.run(sql, true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "permission denied to COPY to a file");
            assert_eq!(sqlstate.as_deref(), Some("42501"));
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[test]
fn only_a_copy_through_the_client_is_told_apart() {
    for sql in [
        "COPY t TO STDOUT",
        "copy t to stdout",
        "/* x */ copy t from stdin",
        "-- load\nCOPY orders (id, note) FROM STDIN WITH (FORMAT csv)",
        "COPY (SELECT 1) TO STDOUT WITH CSV",
        "COPY (SELECT ')' FROM t) TO STDOUT",
        "COPY t TO /* the client */ STDOUT",
        "COPY BINARY t TO STDOUT",
        "COPY t TO STDIN",
        "COPY public.\"orders\" TO STDOUT",
        "COPY public.from TO STDOUT",
        ";COPY t TO STDOUT",
        "; ; copy t from stdin",
    ] {
        assert!(copies_through_the_client(sql), "{sql}");
    }
    for sql in [
        "COPY t TO '/var/lib/postgresql/t.csv'",
        "COPY t FROM '/var/lib/postgresql/t.csv'",
        "COPY t TO PROGRAM 'gzip > /tmp/t.gz'",
        "COPY (SELECT stdout FROM t) TO '/var/lib/postgresql/t.csv'",
        "COPY stdin FROM '/var/lib/postgresql/t.csv'",
        "COPY \"from\" TO 'stdout'",
        "SELECT 'COPY t TO STDOUT'",
        "SELECT E'it\\'s COPY t TO STDOUT'",
        "SELECT $$COPY t TO STDOUT$$",
        "SELECT $body$ COPY t TO STDOUT $body$",
        "-- COPY t TO STDOUT\nSELECT 1",
        "/* COPY t /* nested */ TO STDOUT */ SELECT 1",
        "SELECT \"COPY\" FROM t",
        "PREPARE copy_rows AS SELECT $1",
        "copying",
        ";SELECT 1",
        "",
    ] {
        assert!(!copies_through_the_client(sql), "{sql}");
    }
}

#[tokio::test]
async fn a_refused_copy_that_starts_a_run_drops_earlier_results() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        answer_statement(&mut peer, "SELECT 1", &[("?column?", 23)], &one_row()).await;
        peer
    });
    let ConsoleRun::Rows { result_id, .. } = console.run("SELECT 1", true).await.unwrap() else {
        panic!("not rows");
    };
    assert!(matches!(console.run("COPY t TO STDOUT", true).await.unwrap(), ConsoleRun::Failed { .. }));
    assert_eq!(console.page(result_id, 0).unwrap_err(), "This result is no longer kept. Run the statement again.");
    fake.await.unwrap();
}

// ---- Read-only by transaction, on a database that is not Cloud SQL ----

const PASSWORD: &str = "s3cr3t-Pw";

/// How a console on a PostgreSQL server signs in: as `app`, with nothing about read-only.
fn server_login(password: Option<&str>, options: Option<&str>) -> ConsoleLogin {
    ConsoleLogin {
        user: "app".into(),
        password: password.map(|password| Zeroizing::new(password.to_string())),
        database: "orders".into(),
        read_only: ReadOnlyMode::Transaction,
        options: options.map(str::to_string),
    }
}

/// Opens a console in `Transaction` mode on a fresh duplex and hands back the fake's end and the start-up message.
async fn opened_in_transaction_mode(dial: CancelDial, login: ConsoleLogin) -> (Arc<ConsoleConnection>, ConsoleOpened, DuplexStream, String) {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, startup) = tokio::join!(ConsoleConnection::open(Box::new(client), login, dial), accept_startup(&mut peer));
    let (console, opened, _ended) = open.unwrap();
    (Arc::new(console), opened, peer, startup)
}

/// Expects `BEGIN READ ONLY` as the next thing sent, and answers it.
async fn answer_begin(peer: &mut DuplexStream) {
    assert_eq!(expect_query_next(peer).await, "BEGIN READ ONLY");
    answer_command(peer, "BEGIN").await;
}

/// Expects `command` (`COMMIT` or `ROLLBACK`) as the next thing sent, and answers it.
async fn answer_end(peer: &mut DuplexStream, command: &str) {
    assert_eq!(expect_query_next(peer).await, command);
    answer_command(peer, command).await;
}

#[tokio::test]
async fn transaction_mode_wraps_each_statement() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        for _ in 0..2 {
            answer_begin(&mut peer).await;
            // The prepare comes inside the transaction, then the statement, then the end of the transaction.
            answer_prepare(&mut peer, &[("id", 23)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
            peer.write_all(&rows_answer(&[("id", 23)], &one_row(), "SELECT 1")).await.unwrap();
            answer_end(&mut peer, "COMMIT").await;
        }
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SET LOCAL statement_timeout = 1000");
        answer_command(&mut peer, "SET").await;
        answer_end(&mut peer, "COMMIT").await;
        peer
    });
    for _ in 0..2 {
        let ConsoleRun::Rows { first_page, .. } = console.run("SELECT id FROM orders", true).await.unwrap() else {
            panic!("not rows");
        };
        assert_eq!(first_page, one_row());
    }
    match console.run("SET LOCAL statement_timeout = 1000", true).await.unwrap() {
        ConsoleRun::Done { command_tag, .. } => assert_eq!(command_tag, "SET", "the statement's own tag, not COMMIT's"),
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_failed_statement_rolls_back() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        let failure = error_response("22012", "division by zero", None);
        peer.write_all(&frame(b'E', &failure)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        // A statement the server refuses to prepare rolls back too.
        answer_begin(&mut peer).await;
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        let refusal = error_response("42P01", "relation \"nowhere\" does not exist", Some(15));
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "division by zero");
            assert_eq!(sqlstate.as_deref(), Some("22012"));
        }
        other => panic!("{other:?}"),
    }
    match console.run("SELECT * FROM nowhere", true).await.unwrap() {
        ConsoleRun::Failed { sqlstate, position, .. } => {
            assert_eq!(sqlstate.as_deref(), Some("42P01"));
            assert_eq!(position, Some(15));
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_refused_begin_sends_nothing_more() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        assert_eq!(expect_query_next(&mut peer).await, "BEGIN READ ONLY");
        let refusal = error_response("57P03", "the database system is starting up", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"I")).await.unwrap();
        // The next thing sent is the next statement's transaction.
        answer_begin(&mut peer).await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "the database system is starting up");
            assert_eq!(sqlstate.as_deref(), Some("57P03"));
        }
        other => panic!("{other:?}"),
    }
    let next = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    let _peer = fake.await.unwrap();
    next.abort();
}

#[tokio::test]
async fn a_pooler_that_takes_no_prepared_statements_is_named() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        let refusal = error_response("0A000", "Prepared statements are not supported in transaction mode", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(
                message,
                "Prepared statements are not supported in transaction mode. This server does not take prepared statements, as a pooler in \
                 transaction mode may not. Use its session-mode or direct connection string."
            );
            assert_eq!(sqlstate.as_deref(), Some("0A000"));
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn another_unsupported_feature_keeps_the_servers_message() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        let refusal = error_response("0A000", "cannot use a window function here", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, .. } => assert_eq!(message, "cannot use a window function here"),
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn transaction_commands_are_refused_unsent() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    for sql in [
        "BEGIN",
        "begin isolation level serializable",
        "  /* x */ begin",
        "-- a note\nStart Transaction read write",
        "Commit",
        "END",
        "rollback to savepoint a",
        "ABORT",
        "savepoint a",
        "RELEASE SAVEPOINT a",
        "PREPARE TRANSACTION 'x'",
        "prepare totals AS SELECT 1",
        "COMMIT PREPARED 'x'",
        "SET TRANSACTION READ WRITE",
        "set session characteristics as transaction read write",
        ";commit",
        "; prepare transaction 'x'",
        "SET transaction_read_only = off",
        "RESET transaction_read_only",
    ] {
        match console.run(sql, true).await.unwrap() {
            ConsoleRun::Failed { message, sqlstate, position, elapsed_ms } => {
                assert_eq!(message, TRANSACTION_COMMANDS, "{sql}");
                assert_eq!((sqlstate, position, elapsed_ms), (None, None, 0), "{sql}");
            }
            other => panic!("{sql}: {other:?}"),
        }
    }
    assert_eq!(console.read_rows("COMMIT").await.unwrap_err(), TRANSACTION_COMMANDS);
    // Nothing of the above was sent: the next thing on the wire is the transaction of `select 1`.
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "select 1");
        peer.write_all(&rows_answer(&[("?column?", 23)], &one_row(), "SELECT 1")).await.unwrap();
        answer_end(&mut peer, "COMMIT").await;
        peer
    });
    assert!(matches!(console.run("select 1", true).await.unwrap(), ConsoleRun::Rows { .. }));
    fake.await.unwrap();
}

#[test]
fn only_transaction_commands_are_told_apart() {
    for sql in [
        "BEGIN",
        "  /* x */ begin",
        "/* a /* nested */ note */ COMMIT",
        "Commit;",
        "end",
        "START TRANSACTION",
        "set Transaction snapshot 'x'",
        ";commit",
        "; prepare transaction 'x'",
        ";; /* x */ ; begin",
        "SET LOCAL TRANSACTION READ WRITE",
        "SET SESSION TRANSACTION READ WRITE",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "SET transaction_read_only = off",
        "set local Transaction_Read_Only to off",
        "SET SESSION transaction_read_only = off",
        "RESET transaction_read_only",
    ] {
        assert!(is_transaction_command(sql), "{sql}");
    }
    for sql in [
        "select beginning_balance from t",
        "beginning_balance",
        "endpoint",
        "committed",
        "SET LOCAL statement_timeout = 1000",
        "SET LOCAL statement_timeout = 30000",
        "SET default_transaction_read_only = off",
        "SET LOCAL search_path TO app",
        "RESET ALL",
        "RESET search_path",
        ";select 1",
        "SET search_path TO app",
        "SET SESSION search_path TO app",
        "SHOW transaction_read_only",
        "select 'begin'",
        "-- begin\nselect 1",
        "\"begin\"",
        "(select 1)",
        "",
    ] {
        assert!(!is_transaction_command(sql), "{sql}");
    }
}

#[tokio::test]
async fn cloud_sql_sessions_take_transaction_words_to_the_server() {
    let (console, _ended, mut peer) = opened(unreachable_dial()).await;
    let fake = tokio::spawn(async move {
        answer_prepare(&mut peer, &[]).await;
        assert_eq!(expect_query(&mut peer).await, "BEGIN");
        answer_command(&mut peer, "BEGIN").await;
        peer
    });
    assert!(matches!(console.run("BEGIN", true).await.unwrap(), ConsoleRun::Done { .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn schema_read_rolls_back() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        let mut read = Vec::new();
        for _ in 0..2 {
            answer_begin(&mut peer).await;
            read.push(expect_query_next(&mut peer).await);
            peer.write_all(&rows_answer(&[], &[], "SELECT 0")).await.unwrap();
            answer_end(&mut peer, "ROLLBACK").await;
        }
        (peer, read)
    });
    let tree = crate::session::database_console_schema::read_schema(&console).await.unwrap();
    assert!(tree.schemas.is_empty());
    let (_peer, read) = fake.await.unwrap();
    assert!(read.iter().all(|sql| sql.to_ascii_lowercase().contains("select")), "{read:?}");
}

#[tokio::test]
async fn no_startup_options_for_a_postgres_source() {
    let (console, opened, mut peer, startup) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    assert!(!startup.contains("options"), "{startup}");
    assert!(!startup.contains("read_only"), "{startup}");
    assert!(startup.contains("user\0app\0"), "{startup}");
    assert!(startup.contains("database\0orders\0"), "{startup}");
    assert!(startup.contains("Lunport Console"), "{startup}");
    assert_eq!(
        opened,
        ConsoleOpened { read_only: ReadOnlyMode::Transaction, user: "app".into(), server_version: "16.4".into(), tls: None }
    );
    assert_eq!(serde_json::to_value(&opened).unwrap()["read_only"], "transaction");
    // Nothing was asked to confirm: the first thing sent after the sign-in is a statement's transaction.
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        peer
    });
    let next = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT 1", true).await }
    });
    let _peer = fake.await.unwrap();
    next.abort();
}

#[tokio::test]
async fn record_options_are_sent() {
    let (_console, _, _peer, startup) =
        opened_in_transaction_mode(unreachable_dial(), server_login(None, Some("-c search_path=app"))).await;
    assert!(startup.contains("options\0-c search_path=app\0"), "{startup}");
    assert!(!startup.contains("read_only"), "{startup}");
}

#[tokio::test]
async fn a_cancelled_statement_in_transaction_mode_rolls_back() {
    let (dial, mut dials) = cancel_line();
    let (console, _, mut peer, _) = opened_in_transaction_mode(dial, server_login(None, None)).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM events");
        let mut answer = frame(b'T', &row_description(&[("id", 23)]));
        answer.extend(frame(b'D', &data_row(&[Some("1")])));
        peer.write_all(&answer).await.unwrap();
        running_tx.send(()).unwrap();
        // The cancel request comes on a second connection.
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        drop(cancel);
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT id FROM events", true).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_result_cut_short_ends_its_transaction_once_the_cancel_closed() {
    let (dial, mut dials) = cancel_line();
    let (console, _, mut peer, _) = opened_in_transaction_mode(dial, server_login(None, None)).await;
    let rows: Vec<Vec<Option<String>>> = (0..MAX_RESULT_ROWS + 5).map(|index| vec![Some(index.to_string())]).collect();
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM events");
        let mut answer = frame(b'T', &row_description(&[("id", 23)]));
        for row in &rows {
            answer.extend(frame(b'D', &data_row(&[row[0].as_deref()])));
        }
        peer.write_all(&answer).await.unwrap();
        // Past the row limit the client sends a cancel request; the statement stops.
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        // The transaction ends only once the cancel connection closed.
        let ending = tokio::time::timeout(Duration::from_millis(200), read_frame(&mut peer)).await;
        assert!(ending.is_err(), "nothing is sent while the cancel connection is open");
        drop(cancel);
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    let ConsoleRun::Rows { row_count, truncated, .. } = console.run("SELECT id FROM events", true).await.unwrap() else {
        panic!("not rows");
    };
    assert_eq!(row_count as usize, MAX_RESULT_ROWS);
    assert_eq!(truncated, Some(Truncation::Rows));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_lost_connection_in_transaction_mode_says_the_database() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(ConsoleConnection::open(Box::new(client), server_login(None, None), unreachable_dial()), async {
        read_startup(&mut peer).await;
        // A message the start-up does not expect.
        peer.write_all(&frame(b'D', &data_row(&[Some("1")]))).await.unwrap();
    });
    match open {
        Err(OpenError::Failed(message)) => assert_eq!(message, "The connection to the database was lost."),
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[test]
fn the_mode_follows_the_kind() {
    use crate::sync::databases::tests::{database, postgres};
    let cloud_sql = database("00000000000000c1");
    assert_eq!(console_mode(&cloud_sql, ReadOnlyMode::Locked), Ok(ReadOnlyMode::Locked));
    assert_eq!(console_mode(&cloud_sql, ReadOnlyMode::NotLocked), Ok(ReadOnlyMode::NotLocked));
    assert_eq!(console_mode(&cloud_sql, ReadOnlyMode::Transaction), Err(CLOUD_SQL_MODES.to_string()));
    let server = postgres("00000000000000d1");
    for asked in [ReadOnlyMode::Locked, ReadOnlyMode::NotLocked, ReadOnlyMode::Transaction] {
        assert_eq!(console_mode(&server, asked), Ok(ReadOnlyMode::Transaction));
    }
}

/// An upstream of one scripted server: its connection is the client end of a duplex the test answers, and it records the databases
/// whose password was refused, with the sign-in that was refused. With `saved_refused` it answers that the refused password was the saved
/// one.
struct OneServer {
    client: Mutex<Option<DuplexStream>>,
    tls: Option<TlsState>,
    refused: Mutex<Vec<(String, u64)>>,
    dialled: Mutex<Vec<Option<u64>>>,
    saved_refused: bool,
}

impl OneServer {
    fn new(tls: Option<TlsState>) -> (Arc<OneServer>, DuplexStream) {
        OneServer::refusing_saved(tls, false)
    }

    fn refusing_saved(tls: Option<TlsState>, saved_refused: bool) -> (Arc<OneServer>, DuplexStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let one = OneServer { client: Mutex::new(Some(client)), tls, refused: Mutex::default(), dialled: Mutex::default(), saved_refused };
        (Arc::new(one), server)
    }
}

impl Upstream for OneServer {
    fn prepare(&self, _: &crate::sync::databases::SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
        Err(NotReady::Failed("No preparation is scripted.".into()))
    }

    fn connect(&self, _: &str, material: Option<u64>) -> Dialling {
        self.dialled.lock().unwrap().push(material);
        let client = self.client.lock().unwrap().take();
        Dialling {
            material,
            stream: async move { client.map(|client| Box::new(client) as BoxStream).ok_or_else(|| io::Error::other("dialled once")) }.boxed(),
        }
    }

    fn forget(&self, _: &str, _: u64) {}

    fn release(&self, _: &str) {}

    fn tls_state(&self, _: &str) -> Option<TlsState> {
        self.tls
    }

    fn wrong_password(&self, db: &crate::sync::databases::SavedDatabase, material: u64) -> bool {
        self.refused.lock().unwrap().push((db.id.clone(), material));
        self.saved_refused
    }
}

fn prepared(password: Option<&str>) -> Prepared {
    Prepared { user: "app".into(), material: 3, password: password.map(|password| Zeroizing::new(password.to_string())) }
}

/// Asks for the password in clear text and answers the `p` message's password.
async fn ask_password(peer: &mut DuplexStream) -> String {
    peer.write_all(&frame(b'R', &3u32.to_be_bytes())).await.unwrap();
    let (kind, body) = read_frame(peer).await;
    assert_eq!(kind, b'p');
    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).into_owned()
}

/// Signs in to `db` over `server` with `PASSWORD`, refuses it as a wrong password, and answers the sentence the sign-in failed with.
async fn refused_sign_in(server: &Arc<OneServer>, mut peer: DuplexStream, db: &SavedDatabase) -> String {
    let upstream: Arc<dyn Upstream> = server.clone();
    let cancel = CancelToken::default();
    let (signed_in, sent) = tokio::join!(
        sign_in(&upstream, db, prepared(Some(PASSWORD)), ReadOnlyMode::Transaction, &cancel),
        async {
            read_startup(&mut peer).await;
            let sent = ask_password(&mut peer).await;
            let refusal = error_response("28P01", "password authentication failed for user \"app\"", None);
            peer.write_all(&frame(b'E', &refusal)).await.unwrap();
            sent
        }
    );
    assert_eq!(sent, PASSWORD, "the password goes in the sign-in");
    match signed_in {
        Err(OpenError::Failed(message)) => {
            assert!(!message.contains(PASSWORD));
            message
        }
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[tokio::test]
async fn wrong_password_drops_what_was_remembered() {
    let db = crate::sync::databases::tests::postgres("00000000000000d1");
    let (server, peer) = OneServer::new(Some(TlsState::Verified));
    assert_eq!(refused_sign_in(&server, peer, &db).await, "Wrong password for app on Orders.");
    assert_eq!(*server.refused.lock().unwrap(), vec![("00000000000000d1".to_string(), 3)], "the refused sign-in is named");
}

#[tokio::test]
async fn a_refused_saved_password_says_it_is_asked_for_next_time() {
    let db = crate::sync::databases::tests::postgres("00000000000000d1");
    let (server, peer) = OneServer::refusing_saved(Some(TlsState::Verified), true);
    assert_eq!(
        refused_sign_in(&server, peer, &db).await,
        "Wrong password for app on Orders. The saved password was refused; Lunport asks for it the next time you connect."
    );
}

#[tokio::test]
async fn rds_iam_refusals_name_the_policy_and_other_refusals_keep_the_servers_words() {
    const PAM: &str = "PAM authentication failed for user \"app\"";
    const HINT: &str = "RDS refused IAM authentication for app. Check rds-db:connect and the rds_iam role.";
    for (iam, code, expected) in [(true, "28000", HINT), (true, "28P01", HINT), (true, "53300", PAM), (false, "28000", PAM)] {
        let mut db = crate::sync::databases::tests::rds("00000000000000d1");
        db.server.as_mut().unwrap().rds.as_mut().unwrap().iam = iam;
        let (server, mut peer) = OneServer::new(None);
        let upstream: Arc<dyn Upstream> = server.clone();
        let cancel = CancelToken::default();
        let (signed_in, ()) = tokio::join!(
            sign_in(&upstream, &db, prepared(Some(PASSWORD)), ReadOnlyMode::Transaction, &cancel),
            async {
                read_startup(&mut peer).await;
                peer.write_all(&frame(b'E', &error_response(code, PAM, None))).await.unwrap();
            }
        );
        match signed_in {
            Err(OpenError::Failed(message)) => assert_eq!(message, expected, "iam {iam}, {code}"),
            other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
        }
        // Only a wrong password marks the saved one as refused.
        assert_eq!(server.refused.lock().unwrap().len(), usize::from(code == "28P01"));
    }
}

#[test]
fn both_wrong_password_sentences() {
    let db = crate::sync::databases::tests::postgres("00000000000000d1");
    assert_eq!(wrong_password_sentence("app", &db, false), "Wrong password for app on Orders.");
    assert_eq!(
        wrong_password_sentence("app", &db, true),
        "Wrong password for app on Orders. The saved password was refused; Lunport asks for it the next time you connect."
    );
}

#[tokio::test]
async fn a_wrong_password_names_the_database_on_one_line() {
    let db = SavedDatabase { name: "Orders\n\u{202E}prod".into(), ..crate::sync::databases::tests::postgres("00000000000000d1") };
    let (server, mut peer) = OneServer::new(None);
    let upstream: Arc<dyn Upstream> = server.clone();
    let cancel = CancelToken::default();
    let (signed_in, ()) = tokio::join!(
        sign_in(&upstream, &db, prepared(Some(PASSWORD)), ReadOnlyMode::Transaction, &cancel),
        async {
            read_startup(&mut peer).await;
            ask_password(&mut peer).await;
            peer.write_all(&frame(b'E', &error_response("28P01", "password authentication failed", None))).await.unwrap();
        }
    );
    match signed_in {
        Err(OpenError::Failed(message)) => assert_eq!(message, "Wrong password for app on Orders??prod."),
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[tokio::test]
async fn a_cloud_sql_refusal_of_the_sign_in_is_unchanged() {
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (open, ()) = tokio::join!(ConsoleConnection::open(Box::new(client), login(ReadOnlyMode::Locked), unreachable_dial()), async {
        read_startup(&mut peer).await;
        peer.write_all(&frame(b'E', &error_response("28P01", "password authentication failed", None))).await.unwrap();
    });
    match open {
        Err(OpenError::Failed(message)) => assert_eq!(message, "password authentication failed"),
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[tokio::test]
async fn a_postgres_sign_in_reports_how_its_connection_turned_out() {
    let db = crate::sync::databases::tests::postgres("00000000000000d1");
    let (server, mut peer) = OneServer::new(Some(TlsState::Unverified));
    let upstream: Arc<dyn Upstream> = server.clone();
    let cancel = CancelToken::default();
    let (signed_in, ()) = tokio::join!(
        sign_in(&upstream, &db, prepared(None), ReadOnlyMode::Transaction, &cancel),
        async {
            accept_startup(&mut peer).await;
        }
    );
    let (_connection, opened, _ended) = signed_in.unwrap();
    assert_eq!(opened.tls, Some(TlsState::Unverified));
    assert_eq!(opened.user, "app");
    assert_eq!(*server.dialled.lock().unwrap(), vec![Some(3)], "the sign-in dials the server its sign-in was got ready for");
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_named_by_its_saved_name() {
    let db = crate::sync::databases::tests::postgres("00000000000000d1");
    let (server, _peer) = OneServer::new(None);
    server.client.lock().unwrap().take();
    let upstream: Arc<dyn Upstream> = server;
    match sign_in(&upstream, &db, prepared(None), ReadOnlyMode::Transaction, &CancelToken::default()).await {
        Err(OpenError::Failed(message)) => assert_eq!(message, "Lunport could not reach Orders: dialled once."),
        other => panic!("{:?}", other.map(|(_, opened, _)| opened)),
    }
}

#[tokio::test]
async fn a_pooler_message_that_ends_a_sentence_keeps_its_own_end() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        loop {
            if read_frame(&mut peer).await.0 == b'S' {
                break;
            }
        }
        let refusal = error_response("0A000", "prepared statement not supported.", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, .. } => assert!(message.starts_with("prepared statement not supported. This server"), "{message}"),
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

/// The types of the frames the client still sends until it closes the connection.
async fn kinds_until_closed(peer: &mut DuplexStream) -> Vec<u8> {
    let mut kinds = Vec::new();
    loop {
        let mut header = [0u8; 5];
        if peer.read_exact(&mut header).await.is_err() {
            return kinds;
        }
        let size = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0; size.saturating_sub(4)];
        if peer.read_exact(&mut body).await.is_err() {
            return kinds;
        }
        kinds.push(header[0]);
    }
}

#[tokio::test]
async fn a_refused_commit_is_rolled_back() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        peer.write_all(&rows_answer(&[("id", 23)], &one_row(), "SELECT 1")).await.unwrap();
        assert_eq!(expect_query_next(&mut peer).await, "COMMIT");
        let refusal = error_response("40001", "could not serialize access", None);
        peer.write_all(&frame(b'E', &refusal)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    match console.run("SELECT id FROM orders", true).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "could not serialize access");
            assert_eq!(sqlstate.as_deref(), Some("40001"));
        }
        other => panic!("{other:?}"),
    }
    fake.await.unwrap();
}

#[tokio::test]
async fn a_refused_rollback_ends_the_session() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        peer.write_all(&frame(b'E', &error_response("22012", "division by zero", None))).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        assert_eq!(expect_query_next(&mut peer).await, "ROLLBACK");
        peer.write_all(&frame(b'E', &error_response("XX000", "rollback refused", None))).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        kinds_until_closed(&mut peer).await
    });
    assert_eq!(console.run("SELECT id FROM orders", true).await.unwrap_err(), ENDED);
    assert_eq!(console.run("SELECT 1", true).await.unwrap_err(), ENDED);
    assert_eq!(console.read_rows("SELECT 1").await.unwrap_err(), ENDED);
    drop(console);
    assert!(!fake.await.unwrap().contains(&b'Q'), "nothing more was sent");
}

#[tokio::test(start_paused = true)]
async fn a_cancel_that_does_not_stop_ends_a_transaction_mode_session_without_ending_the_transaction() {
    let (dial, mut dials) = cancel_line();
    let (console, _, mut peer, _) = opened_in_transaction_mode(dial, server_login(None, None)).await;
    let (running_tx, running_rx) = oneshot::channel();
    let cancel_side = tokio::spawn(async move {
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
    });
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("?column?", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT pg_sleep(600)");
        running_tx.send(()).unwrap();
        // The statement never stops; the fake answers nothing more.
        kinds_until_closed(&mut peer).await
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run("SELECT pg_sleep(600)", true).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert_eq!(running.await.unwrap().unwrap_err(), CANCEL_DID_NOT_STOP);
    assert_eq!(console.run("SELECT 1", true).await.unwrap_err(), ENDED);
    drop(console);
    assert!(!fake.await.unwrap().contains(&b'Q'), "neither COMMIT nor ROLLBACK was sent");
    cancel_side.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_closing_statement_that_goes_unanswered_ends_the_session() {
    for (failing, closing) in [(false, "COMMIT"), (true, "ROLLBACK")] {
        let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
        let fake = tokio::spawn(async move {
            answer_begin(&mut peer).await;
            answer_prepare(&mut peer, &[("id", 23)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
            if failing {
                peer.write_all(&frame(b'E', &error_response("22012", "division by zero", None))).await.unwrap();
                peer.write_all(&frame(b'Z', b"E")).await.unwrap();
            } else {
                peer.write_all(&rows_answer(&[("id", 23)], &one_row(), "SELECT 1")).await.unwrap();
            }
            assert_eq!(expect_query_next(&mut peer).await, closing);
            // The network drops as the transaction closes: no answer ever comes, and the connection stays open.
            kinds_until_closed(&mut peer).await
        });
        let started = tokio::time::Instant::now();
        let run = tokio::time::timeout(CANCEL_WITHIN * 3, console.run("SELECT id FROM orders", true)).await;
        assert_eq!(run.expect("the run ends").unwrap_err(), ENDED, "an unanswered {closing}");
        assert!(started.elapsed() >= CANCEL_WITHIN, "it waited for the answer as long as a cancel");
        assert_eq!(console.run("SELECT 1", true).await.unwrap_err(), ENDED);
        drop(console);
        assert!(!fake.await.unwrap().contains(&b'Q'), "nothing more was sent after {closing}");
    }
}

#[tokio::test]
async fn a_lost_connection_mid_statement_sends_no_end_of_transaction() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        // The server goes away while the statement runs.
    });
    assert_eq!(console.run("SELECT id FROM orders", true).await.unwrap_err(), ENDED);
    fake.await.unwrap();
    assert_eq!(console.run("SELECT 1", true).await.unwrap_err(), ENDED);
}

#[tokio::test]
async fn a_dropped_run_ends_the_session() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        running_tx.send(()).unwrap();
        // The answer is withheld.
        kinds_until_closed(&mut peer).await
    });
    {
        let run = console.run("SELECT id FROM orders", true);
        tokio::pin!(run);
        tokio::select! {
            _ = &mut run => panic!("the statement was answered"),
            _ = running_rx => {}
        }
        // The run is dropped here, inside its transaction.
    }
    assert_eq!(console.run("SELECT 1", true).await.unwrap_err(), ENDED);
    assert_eq!(console.read_rows("SELECT 1").await.unwrap_err(), ENDED);
    drop(console);
    assert!(!fake.await.unwrap().contains(&b'Q'), "nothing more was sent");
}

// ---- Documents in transaction mode ----

#[tokio::test]
async fn each_document_runs_in_its_own_transaction_and_keeps_the_others_results() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let fake = tokio::spawn(async move {
        for _ in 0..2 {
            answer_begin(&mut peer).await;
            answer_prepare(&mut peer, &[("id", 23)]).await;
            assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
            peer.write_all(&rows_answer(&[("id", 23)], &one_row(), "SELECT 1")).await.unwrap();
            answer_end(&mut peer, "COMMIT").await;
        }
        // The refused transaction command is not sent; the failed statement is rolled back.
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        let failure = error_response("22012", "division by zero", None);
        peer.write_all(&frame(b'E', &failure)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    let ConsoleRun::Rows { result_id: table, .. } = console.run_for_document("SELECT id FROM orders", true, Some("table")).await.unwrap()
    else {
        panic!("not rows");
    };
    let ConsoleRun::Rows { result_id: query, .. } = console.run_for_document("SELECT id FROM orders", true, Some("query")).await.unwrap()
    else {
        panic!("not rows");
    };
    match console.run_for_document("COMMIT", true, Some("query")).await.unwrap() {
        ConsoleRun::Failed { message, .. } => assert_eq!(message, TRANSACTION_COMMANDS),
        other => panic!("{other:?}"),
    }
    assert_eq!(console.page(query, 0).unwrap_err(), RESULT_GONE);
    assert_eq!(console.page(table, 0).unwrap(), one_row());
    match console.run_for_document("SELECT id FROM orders", true, None).await.unwrap() {
        ConsoleRun::Failed { message, sqlstate, .. } => {
            assert_eq!(message, "division by zero");
            assert_eq!(sqlstate.as_deref(), Some("22012"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(console.page(table, 0).unwrap(), one_row());
    fake.await.unwrap();
}

#[tokio::test]
async fn a_cancelled_statement_of_a_document_rolls_back() {
    let (dial, mut dials) = cancel_line();
    let (console, _, mut peer, _) = opened_in_transaction_mode(dial, server_login(None, None)).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM events");
        let mut answer = frame(b'T', &row_description(&[("id", 23)]));
        answer.extend(frame(b'D', &data_row(&[Some("1")])));
        peer.write_all(&answer).await.unwrap();
        running_tx.send(()).unwrap();
        let mut cancel = dials.recv().await.unwrap();
        assert_eq!(read_cancel_request(&mut cancel).await, (7, 11));
        drop(cancel);
        let canceled = error_response("57014", "canceling statement due to user request", None);
        peer.write_all(&frame(b'E', &canceled)).await.unwrap();
        peer.write_all(&frame(b'Z', b"E")).await.unwrap();
        answer_end(&mut peer, "ROLLBACK").await;
        peer
    });
    let running = tokio::spawn({
        let console = console.clone();
        async move { console.run_for_document("SELECT id FROM events", true, Some("events")).await }
    });
    running_rx.await.unwrap();
    console.cancel().await.unwrap();
    assert!(matches!(running.await.unwrap().unwrap(), ConsoleRun::Canceled { .. }));
    fake.await.unwrap();
}

#[tokio::test]
async fn a_dropped_run_of_a_document_ends_the_session() {
    let (console, _, mut peer, _) = opened_in_transaction_mode(unreachable_dial(), server_login(None, None)).await;
    let (running_tx, running_rx) = oneshot::channel();
    let fake = tokio::spawn(async move {
        answer_begin(&mut peer).await;
        answer_prepare(&mut peer, &[("id", 23)]).await;
        assert_eq!(expect_query_next(&mut peer).await, "SELECT id FROM orders");
        running_tx.send(()).unwrap();
        // The answer is withheld.
        kinds_until_closed(&mut peer).await
    });
    {
        let run = console.run_for_document("SELECT id FROM orders", true, Some("orders"));
        tokio::pin!(run);
        tokio::select! {
            _ = &mut run => panic!("the statement was answered"),
            _ = running_rx => {}
        }
        // The run is dropped here, inside its transaction.
    }
    assert_eq!(console.run_for_document("SELECT 1", true, Some("query")).await.unwrap_err(), ENDED);
    console.discard_document(Some("orders"));
    drop(console);
    assert!(!fake.await.unwrap().contains(&b'Q'), "nothing more was sent");
}

#[test]
fn an_opening_console_keeps_the_workspace_alive_until_it_is_closed() {
    let consoles = Consoles::default();
    assert!(!consoles.has_sessions());
    let (_, cancel) = consoles.begin("console").unwrap();
    assert!(consoles.has_sessions());
    consoles.close("console");
    assert!(cancel.is_cancelled());
    assert!(!consoles.has_sessions());
}
