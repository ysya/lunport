//! One native SQL tab over a disposable SSH server to a disposable PostgreSQL cluster.
use super::{
    postgres_test_cluster::Cluster,
    sql::{ConsoleRun, ReadOnlyMode, SqlOpen, SqlRequest},
    terminal::Prompt,
    DesktopCore, HostDraft,
};
use crate::{
    error::AppError,
    session::{app::AppKeyStore, auth::KeyStore},
    ssh::{
        testing::harness::{self, Sshd, SshdOptions},
        HostKey,
    },
    sync::{
        databases::{self, DatabaseNetwork, TlsMode},
        engine,
        record_commands::edit_records,
        testkit::MemKeychain,
    },
};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OpenSSH and PostgreSQL server tools"]
async fn saved_postgres_route_verifies_ssh_identity_queries_and_releases_the_backend() {
    let tools = harness::tools().expect("OpenSSH tools are required for this integration test");
    let pg = Cluster::start().await;
    let root = tempfile::tempdir().unwrap();
    let (core, _wake) = DesktopCore::activate(
        engine::acquire_engine_lock(root.path()).unwrap(),
        root.path().join("sync-state.json"),
        root.path().join(".ssh"),
        Some(root.path().into()),
        Arc::new(MemKeychain::default()),
    )
    .unwrap();
    core.generate_key("route-key").unwrap();
    let key = core.snapshot().unwrap().keys.remove(0);
    let public = AppKeyStore { app: core.clone() }
        .key(&key.id)
        .unwrap()
        .public_key;
    let server_options = || SshdOptions {
        authorized_keys: vec![public.clone()],
        extra_config: vec![
            "LogLevel DEBUG1".into(),
            format!("PermitOpen 127.0.0.1:{}", pg.port),
        ],
        ..Default::default()
    };
    let ssh = Sshd::start(&tools, server_options());
    let host = HostDraft {
        alias: "web-1".into(),
        hostname: "127.0.0.1".into(),
        user: ssh.user.clone(),
        port: ssh.port,
    };
    core.create_host_with_key(&host, Some(&key)).unwrap();
    let mut db = databases::tests::postgres("00000000000000d1");
    db.network = DatabaseNetwork::Private;
    let host_id = core.snapshot().unwrap().hosts.remove(0).id;
    db.via_host = Some(host_id.clone());
    db.default_database = "postgres".into();
    let target = db.server.as_mut().unwrap();
    target.host = "127.0.0.1".into();
    target.port = pg.port;
    target.tls = TlsMode::Disable;
    core.with_env(|env| {
        edit_records(env, |state, now| {
            databases::set(state, &db.id, None, Some(db.clone()), now)
                .map_err(|e| AppError::Other(e.to_string()))
        })
    })
    .unwrap();

    let begin = || {
        let (send, events) = tokio::sync::mpsc::unbounded_channel();
        let (approvals, routes) = core.sql_routes(Arc::new(move |event| {
            let _ = send.send(event);
        }));
        let opener = core.clone();
        let database_id = db.id.clone();
        let open = tokio::spawn(async move {
            opener
                .sql()
                .open_with_routes("console".into(), database_id, SqlRequest::Connect, routes)
                .await
        });
        (approvals, events, open)
    };
    let wait = Duration::from_secs(15);
    let (closed, mut events, cancelled) = begin();
    let stale = timeout(wait, events.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let expected = HostKey::from_openssh_line(ssh.host_public_line())
        .unwrap()
        .fingerprint;
    core.sql().close("console");
    assert!(closed.answer(&stale, Some(expected.clone())).is_err());
    assert!(timeout(wait, cancelled).await.unwrap().unwrap().is_err());

    let (approvals, mut events, open) = begin();
    let prompt = timeout(wait, events.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("a host key challenge");
    let Prompt::HostKey(request) = &prompt else {
        panic!("expected the SSH host identity");
    };
    assert_eq!(request.alias, host.alias);
    assert_eq!(request.hostname, host.hostname);
    assert_eq!(request.port, host.port);
    assert!(request.ai.is_none());
    assert_eq!(request.fingerprint, expected);
    assert!(request.changed.is_none());
    approvals.answer(&prompt, Some(expected.clone())).unwrap();
    let SqlOpen::PasswordRequired { message } =
        timeout(wait, open).await.unwrap().unwrap().unwrap()
    else {
        panic!("the server requires a PostgreSQL password");
    };
    assert!(message.contains(&db.name) && message.contains("app"));
    let saved_pin = || {
        let state =
            crate::sync::record_runtime::read_saved_records(&root.path().join("sync-state.json"))
                .unwrap();
        crate::sync::record_repository::get_host(&state, &host_id)
            .unwrap()
            .host
            .payload
            .host_key
            .unwrap()
            .fingerprint
    };
    assert_eq!(saved_pin(), expected);
    core.sql().close("console");
    let ssh = ssh.rotate(&tools, server_options());
    let replacement = HostKey::from_openssh_line(ssh.host_public_line())
        .unwrap()
        .fingerprint;
    assert_ne!(replacement, expected);
    let (approvals, mut events, open) = begin();
    let rotated = timeout(wait, events.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("a rotated host key challenge");
    let Prompt::HostKey(request) = &rotated else {
        panic!("expected changed SSH identity")
    };
    assert_eq!(request.alias, host.alias);
    assert_eq!(request.hostname, host.hostname);
    assert_eq!(request.port, host.port);
    assert!(request.ai.is_none());
    assert_eq!(request.changed.as_ref().unwrap().fingerprint, expected);
    assert_eq!(request.fingerprint, replacement);
    assert_eq!(saved_pin(), expected);
    approvals
        .answer(&rotated, Some(replacement.clone()))
        .unwrap();
    let SqlOpen::PasswordRequired { message } =
        timeout(wait, open).await.unwrap().unwrap().unwrap()
    else {
        panic!("the verified replacement should advance to SQL authentication");
    };
    assert!(message.contains(&db.name));
    assert_eq!(saved_pin(), replacement);
    let (_approvals, routes) = core.sql_routes(Arc::new(|event| {
        assert!(
            event.is_none(),
            "the verified route should not prompt again"
        )
    }));
    let opened = timeout(
        wait,
        core.sql().open_with_routes(
            "console".into(),
            db.id,
            SqlRequest::Password(pg.password.clone()),
            routes,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(opened,SqlOpen::Opened(ref info) if info.read_only == ReadOnlyMode::Transaction)
    );
    let ConsoleRun::Rows { first_page, .. } = core
        .sql()
        .run("console", "SELECT 'routed-sentinel', pg_backend_pid()")
        .await
        .unwrap()
    else {
        panic!("expected a row from the routed PostgreSQL backend");
    };
    assert_eq!(first_page[0][0].as_deref(), Some("routed-sentinel"));
    let backend: i32 = first_page[0][1].as_ref().unwrap().parse().unwrap();
    let ssh_log = ssh.log();
    assert!(
        ssh_log.contains("direct-tcpip")
            && ssh_log.contains(&format!("target 127.0.0.1 port {}", pg.port)),
        "sshd must receive the forwarding request for this PostgreSQL port"
    );

    let mut observer = tokio_postgres::Config::new();
    observer
        .host("127.0.0.1")
        .port(pg.port)
        .dbname("postgres")
        .user("app")
        .password(&pg.password);
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", pg.port))
        .await
        .unwrap();
    let (client, connection) = observer
        .connect_raw(socket, tokio_postgres::NoTls)
        .await
        .unwrap();
    let background = tokio::spawn(connection);
    let backend_exists = || async {
        client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
                &[&backend],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    };
    assert!(backend_exists().await);
    let ended = core.sql().ended("console").unwrap();
    core.sql().close("console");
    timeout(wait, ended).await.unwrap();
    timeout(wait, async {
        while backend_exists().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert!(core.sql().schema("console").await.is_err());
    drop(client);
    background.await.unwrap().unwrap();
}
