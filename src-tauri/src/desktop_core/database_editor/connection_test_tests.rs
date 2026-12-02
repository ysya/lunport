//! The native editor's connection test against a fake PostgreSQL server on a loopback port, directly and through a disposable SSH server.
use super::*;
use crate::desktop_core::{
    database_editor::{new_database, LoginChange},
    tests::open_fixture,
};
use crate::session::pg_fake::{data_row, frame, row_description};
use crate::sync::databases::{DatabaseKind, DatabaseNetwork, TlsMode};
use crate::sync::testkit::MemKeychain;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(15);
/// The code of `AuthenticationCleartextPassword`.
const CLEAR_TEXT_PASSWORD: u32 = 3;

fn draft(kind: DatabaseKind, port: u16) -> SavedDatabase {
    let mut db = new_database(kind);
    db.name = "Orders".into();
    db.default_database = "orders".into();
    let server = db.server.as_mut().unwrap();
    server.host = "127.0.0.1".into();
    server.port = port;
    server.user = "app".into();
    server.tls = TlsMode::Disable;
    db
}

async fn message(socket: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    socket.read_exact(&mut head).await.ok()?;
    let mut body = vec![0; u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize - 4];
    socket.read_exact(&mut body).await.ok()?;
    Some((head[0], body))
}

/// A PostgreSQL server on 127.0.0.1 that takes one connection in clear text, asks for the password, signs the client in and
/// answers its queries with version 16.4. It reports the password it was sent once the client is gone.
async fn serve() -> (u16, tokio::task::JoinHandle<Option<String>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let talk = async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await.unwrap();
            let mut startup = vec![0; u32::from_be_bytes(length) as usize - 4];
            socket.read_exact(&mut startup).await.unwrap();
            let ask = frame(b'R', &CLEAR_TEXT_PASSWORD.to_be_bytes());
            socket.write_all(&ask).await.unwrap();
            let password = match message(&mut socket).await {
                Some((b'p', body)) => Some(
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).into_owned(),
                ),
                _ => return None,
            };
            let mut key = 7u32.to_be_bytes().to_vec();
            key.extend_from_slice(&11u32.to_be_bytes());
            for reply in [
                frame(b'R', &0u32.to_be_bytes()),
                frame(b'K', &key),
                frame(b'Z', b"I"),
            ] {
                socket.write_all(&reply).await.unwrap();
            }
            while let Some((kind, _)) = message(&mut socket).await {
                if kind != b'Q' {
                    continue;
                }
                for reply in [
                    frame(b'T', &row_description(&[("server_version", 25)])),
                    frame(b'D', &data_row(&[Some("16.4")])),
                    frame(b'C', b"SHOW\0"),
                    frame(b'Z', b"I"),
                ] {
                    socket.write_all(&reply).await.unwrap();
                }
            }
            password
        };
        timeout(WAIT, talk)
            .await
            .expect("the fake server is done in time")
    });
    (port, server)
}

async fn closed_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    listener.local_addr().unwrap().port()
}

fn silent() -> Arc<dyn Fn(Option<Prompt>) + Send + Sync> {
    Arc::new(|prompt| assert!(prompt.is_none(), "a direct test asks nothing"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_draft_is_tested_with_the_typed_password_and_nothing_is_saved() {
    let root = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemKeychain::default());
    let core = open_fixture(root.path(), keys.clone()).unwrap();
    let (port, server) = serve().await;
    let (approvals, test) = core.database_test(silent());
    let result = timeout(
        WAIT,
        test.run(
            draft(DatabaseKind::Postgres, port),
            Some("fixture value".into()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.server_version, "16.4");
    assert!(test_result_line(&result).starts_with("Connected · PostgreSQL 16.4 · Not encrypted · "));
    assert_eq!(server.await.unwrap().as_deref(), Some("fixture value"));
    assert!(approvals.target().is_none());
    assert!(core.snapshot().unwrap().databases.is_empty());
    assert!(std::fs::read_to_string(&core.state_path)
        .map_or(true, |saved| !saved.contains("fixture value")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_database_is_tested_with_the_password_this_device_holds() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let (port, server) = serve().await;
    let saved = core
        .save_database(None, draft(DatabaseKind::Postgres, port))
        .unwrap();
    core.change_database_login(
        &saved,
        LoginChange::replace("fixture value".into(), true).unwrap(),
    )
    .unwrap();
    let (_approvals, test) = core.database_test(silent());
    timeout(WAIT, test.run(saved.database.clone(), None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.await.unwrap().as_deref(), Some("fixture value"));

    // A typed password takes the place of the saved one for the test alone.
    let (port, server) = serve().await;
    let mut edited = saved.database.clone();
    edited.server.as_mut().unwrap().port = port;
    let (_approvals, test) = core.database_test(silent());
    timeout(WAIT, test.run(edited, Some("typed value".into())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.await.unwrap().as_deref(), Some("typed value"));
    assert_eq!(
        core.open_database_editor(&saved.database.id)
            .unwrap()
            .0
            .database,
        saved.database
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_cancelled_or_unreachable_test_says_why() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let port = closed_port().await;
    let run = |draft: SavedDatabase, cancel: bool| {
        let (_approvals, test) = core.database_test(silent());
        if cancel {
            test.canceller().cancel();
        }
        async move { timeout(WAIT, test.run(draft, None)).await.unwrap() }
    };
    assert_eq!(
        run(draft(DatabaseKind::Mysql, port), false)
            .await
            .unwrap_err(),
        "Lunport can test only PostgreSQL connections for now."
    );
    let mut unnamed = draft(DatabaseKind::Postgres, port);
    unnamed.name = " ".into();
    assert_eq!(
        run(unnamed.clone(), false).await.unwrap_err(),
        "Enter a database name (up to 128 characters)."
    );
    assert_eq!(test_draft(unnamed).name, "Connection test");
    assert!(run(draft(DatabaseKind::Postgres, port), false)
        .await
        .unwrap_err()
        .starts_with("Could not reach the server: Could not connect to 127.0.0.1: "));
    assert_eq!(
        run(draft(DatabaseKind::Postgres, port), true)
            .await
            .unwrap_err(),
        "The test was cancelled."
    );

    // A host the library does not hold is not gone through, and nobody is asked about it.
    let mut routed = draft(DatabaseKind::Postgres, port);
    routed.network = DatabaseNetwork::Private;
    routed.via_host = Some("00000000000000b9".into());
    assert!(run(routed, false)
        .await
        .unwrap_err()
        .starts_with("Could not reach the server: "));
}

#[test]
fn result_lines_and_the_tested_connection_read_as_the_editor_shows_them() {
    let test = |tls| ConnectionTest {
        tls,
        server_version: "16.4".into(),
        elapsed_ms: 212,
    };
    assert_eq!(
        test_result_line(&test(TlsState::Verified)),
        "Connected · PostgreSQL 16.4 · TLS · verified · 212 ms"
    );
    assert_eq!(
        test_result_line(&test(TlsState::Unverified)),
        "Connected · PostgreSQL 16.4 · TLS · not verified · 212 ms"
    );
    assert!(test_failure_line("Sign-in failed: password missing")
        .starts_with("Sign-in failed: The server asks for a password."));
    assert_eq!(
        test_failure_line("Sign-in failed: Wrong password for app."),
        "Sign-in failed: Wrong password for app."
    );

    let tested = draft(DatabaseKind::Postgres, 5432);
    let mut renamed = tested.clone();
    renamed.name = "Warehouse".into();
    renamed.environment = crate::sync::databases::DatabaseEnvironment::Prod;
    assert!(same_connection(&tested, &renamed));
    let mut moved = tested.clone();
    moved.server.as_mut().unwrap().options = Some("-c search_path=orders".into());
    assert!(!same_connection(&tested, &moved));
    let mut routed = tested.clone();
    routed.via_host = Some("00000000000000b9".into());
    assert!(!same_connection(&tested, &routed));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_draft_through_a_host_asks_for_its_key_and_binds_the_answer_to_that_route() {
    use crate::desktop_core::HostDraft;
    use crate::session::{app::AppKeyStore, auth::KeyStore};
    use crate::ssh::testing::harness::{self, Sshd, SshdOptions};
    use crate::ssh::HostKey;

    let Some(tools) = harness::tools() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    core.generate_key("route-key").unwrap();
    let key = core.snapshot().unwrap().keys.remove(0);
    let public = AppKeyStore { app: core.clone() }
        .key(&key.id)
        .unwrap()
        .public_key;
    let (port, server) = serve().await;
    let ssh = Sshd::start(
        &tools,
        SshdOptions {
            authorized_keys: vec![public],
            extra_config: vec![format!("PermitOpen 127.0.0.1:{port}")],
            ..Default::default()
        },
    );
    let mut host = HostDraft {
        alias: "web-1".into(),
        hostname: "127.0.0.1".into(),
        user: ssh.user.clone(),
        port: ssh.port,
    };
    core.create_host_with_key(&host, Some(&key)).unwrap();
    let saved_host = core.snapshot().unwrap().hosts.remove(0);
    let mut db = draft(DatabaseKind::Postgres, port);
    db.network = DatabaseNetwork::Private;
    db.via_host = Some(saved_host.id.clone());
    let expected = HostKey::from_openssh_line(ssh.host_public_line())
        .unwrap()
        .fingerprint;
    let begin = |db: SavedDatabase| {
        let (send, events) = tokio::sync::mpsc::unbounded_channel();
        let (approvals, test) = core.database_test(Arc::new(move |event| {
            let _ = send.send(event);
        }));
        let run = tokio::spawn(test.run(db, Some("fixture value".into())));
        (approvals, events, run)
    };

    // An answer given after the route host changed reaches nobody.
    let (approvals, mut events, run) = begin(db.clone());
    let stale = timeout(WAIT, events.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("a host key question");
    host.alias = "web-1-renamed".into();
    core.update_host(&saved_host, &host).unwrap();
    assert!(approvals
        .answer(&stale, Some(expected.clone()))
        .unwrap_err()
        .contains("route host changed"));
    assert!(timeout(WAIT, run)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .starts_with("Could not reach the server: "));

    let (approvals, mut events, run) = begin(db);
    let prompt = timeout(WAIT, events.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("a host key question");
    let Prompt::HostKey(request) = &prompt else {
        panic!("expected the SSH host identity");
    };
    assert_eq!(request.fingerprint, expected);
    assert!(request.ai.is_none());
    assert!(approvals
        .target()
        .unwrap()
        .starts_with("Via web-1-renamed ("));
    approvals.answer(&prompt, Some(expected)).unwrap();
    let result = timeout(WAIT, run).await.unwrap().unwrap().unwrap();
    assert_eq!(result.server_version, "16.4");
    assert_eq!(server.await.unwrap().as_deref(), Some("fixture value"));
    assert!(core.snapshot().unwrap().databases.is_empty());
}
