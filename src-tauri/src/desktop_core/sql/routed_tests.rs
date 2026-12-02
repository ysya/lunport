use super::*;
use crate::session::database_ports::{BoxStream, Dialling, NotReady, Prepared};
use crate::session::pg_fake::{
    accept_startup, data_row, error_response, expect_query, frame, read_startup, row_description,
};
use crate::sync::databases::tests::{database, saved_on_this_device, state};
use tokio::io::{AsyncWriteExt, DuplexStream};

const ID: &str = "00000000000000d1";

struct Instance {
    user: Mutex<String>,
    peer: Mutex<Option<DuplexStream>>,
}

impl Upstream for Instance {
    fn prepare(&self, _: &SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
        Ok(Prepared {
            user: self.user.lock().unwrap().clone(),
            material: 1,
            password: None,
        })
    }

    fn connect(&self, _: &str, _: Option<u64>) -> Dialling {
        let client = self
            .peer
            .lock()
            .unwrap()
            .take()
            .expect("only an authorized attempt should dial");
        Dialling {
            material: Some(1),
            stream: Box::pin(async move { Ok(Box::new(client) as BoxStream) }),
        }
    }

    fn forget(&self, _: &str, _: u64) {}
    fn release(&self, _: &str) {}
}

struct Fixture {
    records: Arc<Mutex<crate::sync::records_v3::SyncStateV3>>,
    sql: SqlService,
    db: Arc<Mutex<SavedDatabase>>,
    instance: Arc<Instance>,
}

impl Fixture {
    fn new() -> Self {
        let db = Arc::new(Mutex::new(database(ID)));
        let current = db.clone();
        let records = Arc::new(Mutex::new(state()));
        let source = records.clone();
        let sql = SqlService::new(
            Arc::new(move || {
                Ok(saved_on_this_device(
                    &source.lock().unwrap(),
                    &current.lock().unwrap(),
                ))
            }),
            Arc::new(|_| panic!("Cloud SQL must not use a database password store")),
        );
        Self {
            records,
            sql,
            db,
            instance: Arc::new(Instance {
                user: Mutex::new("frank@example.com".into()),
                peer: Mutex::default(),
            }),
        }
    }

    fn peer(&self) -> DuplexStream {
        let (client, peer) = tokio::io::duplex(4096);
        self.instance.peer.lock().unwrap().replace(client);
        peer
    }

    async fn open(&self, request: SqlRequest) -> Result<SqlOpen, String> {
        let instance = self.instance.clone();
        let routes = SqlRoutes::new(Arc::new(move |attempt, _, _, _, _| {
            assert!(attempt.saved.db.is_cloud_sql());
            Ok(instance.clone())
        }));
        self.sql
            .open_with_routes("tab".into(), ID.into(), request, routes)
            .await
    }

    async fn refuse_lock(&self) {
        let mut peer = self.peer();
        let (result, ()) = tokio::join!(self.open(SqlRequest::Connect), async {
            assert!(read_startup(&mut peer)
                .await
                .contains("cloudsql_session_read_only=locked"));
            let error = error_response(
                "42704",
                "unrecognized configuration parameter cloudsql_session_read_only",
                None,
            );
            peer.write_all(&frame(b'E', &error)).await.unwrap();
        });
        assert!(
            matches!(result.unwrap(), SqlOpen::LockUnsupported { message } if message.contains("acme-prod-123456:asia-east1:orders-pg") && message.contains("frank@example.com"))
        );
        assert!(self.sql.ended("tab").is_err());
    }

    async fn confirm(&self, request: SqlRequest, setting: &str, value: &str) -> ReadOnlyMode {
        let mut peer = self.peer();
        let (result, ()) = tokio::join!(self.open(request), async {
            let startup = accept_startup(&mut peer).await;
            assert!(startup.contains(&format!("{setting}={value}")));
            assert_eq!(expect_query(&mut peer).await, format!("SHOW {setting}"));
            let mut answer = frame(b'T', &row_description(&[(setting, 25)]));
            answer.extend(frame(b'D', &data_row(&[Some(value)])));
            answer.extend(frame(b'C', b"SHOW\0"));
            answer.extend(frame(b'Z', b"I"));
            peer.write_all(&answer).await.unwrap();
        });
        match result.unwrap() {
            SqlOpen::Opened(opened) => opened.read_only,
            _ => panic!("expected an opened session"),
        }
    }
}

#[tokio::test]
async fn cloud_console_requires_explicit_fallback_and_reconnects_locked() {
    let fixture = Fixture::new();
    assert!(fixture.open(SqlRequest::WithoutLock).await.is_err());
    fixture.refuse_lock().await;
    assert_eq!(
        fixture
            .confirm(
                SqlRequest::WithoutLock,
                "default_transaction_read_only",
                "on"
            )
            .await,
        ReadOnlyMode::NotLocked
    );
    fixture.sql.close("tab");
    assert_eq!(
        fixture
            .confirm(SqlRequest::Connect, "cloudsql_session_read_only", "locked")
            .await,
        ReadOnlyMode::Locked
    );
}

#[tokio::test]
async fn cloud_fallback_is_invalidated_by_close_target_or_account_change() {
    let fixture = Fixture::new();
    fixture.refuse_lock().await;
    fixture.sql.close("tab");
    assert!(fixture
        .open(SqlRequest::WithoutLock)
        .await
        .unwrap_err()
        .contains("confirmation has changed"));
    fixture.refuse_lock().await;
    fixture.db.lock().unwrap().instance = "another-instance".into();
    assert!(fixture
        .open(SqlRequest::WithoutLock)
        .await
        .unwrap_err()
        .contains("confirmation has changed"));
    fixture.db.lock().unwrap().instance = "orders-pg".into();
    fixture.refuse_lock().await;
    *fixture.instance.user.lock().unwrap() = "ops@example.com".into();
    assert!(fixture
        .open(SqlRequest::WithoutLock)
        .await
        .unwrap_err()
        .contains("account changed"));
}
#[tokio::test]
async fn cloud_confirmation_binds_the_jump_hosts_endpoint() {
    use crate::sync::{
        databases::tests::ROUTE_HOST, record_repository as repo, records_v3::HostScope,
    };
    let fixture = Fixture::new();
    let jump = "00000000000000ef";
    let mut state = crate::session::database_upstream::tests::library();
    let mut web = repo::get_host(&state, ROUTE_HOST).unwrap();
    let mut gateway = web.host.payload.clone();
    gateway.alias = "gateway".into();
    gateway.hostname = "gateway.example.com".into();
    state = repo::create_host(&state, jump, HostScope::Local, gateway.clone(), 2).unwrap();
    web.host.payload.jump = vec![jump.into()];
    state = repo::update_host(&state, ROUTE_HOST, &web.revision, web.host.payload, 3).unwrap();
    *fixture.db.lock().unwrap() = crate::sync::databases::tests::through_host(ID);
    *fixture.records.lock().unwrap() = state.clone();
    let bound = Target::read(
        &saved_on_this_device(&state, &fixture.db.lock().unwrap()),
        ID,
    )
    .unwrap();
    assert!(bound
        .description()
        .contains("gateway (gateway.example.com:22) → web-1 (fixture.invalid:22)"));
    fixture.refuse_lock().await;
    let revision = repo::get_host(&state, jump).unwrap().revision;
    gateway.hostname = "moved.example.com".into();
    *fixture.records.lock().unwrap() =
        repo::update_host(&state, jump, &revision, gateway, 4).unwrap();
    assert!(fixture
        .open(SqlRequest::WithoutLock)
        .await
        .unwrap_err()
        .contains("confirmation has changed"));
}

#[test]
fn changed_cloud_target_cannot_receive_a_pending_grant_answer() {
    use crate::{desktop_core::terminal::Interaction, session::protocol::GrantPrompt};
    use std::time::Duration;

    let fixture = Fixture::new();
    let (send, receive) = std::sync::mpsc::channel();
    let (approvals, interaction) = Interaction::new(
        "database",
        Arc::new(move |prompt| {
            let _ = send.send(prompt);
        }),
    );
    let library = fixture.sql.library.clone();
    let saved = Target::read(&library().unwrap(), ID).unwrap();
    let cancel = CancelToken::default();
    let owner = interaction.owner(cancel.clone());
    let scoped = SqlApprovals {
        approvals,
        library,
        active: Arc::new(Mutex::new(Some(ApprovalTarget {
            attempt: RouteAttempt::new(saved),
            cancel,
        }))),
    };
    let grant = GrantPrompt {
        project: "acme-prod-123456".into(),
        entitlement: "prod-operate".into(),
        minutes: 10,
        max_minutes: Some(60),
        justification: None,
        suggested: None,
    };
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            owner.ask(
                QuestionKind::Grant,
                &grant.to_text(),
                true,
                Some(Instant::now() + Duration::from_secs(5)),
            )
        });
        let prompt = receive
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        assert!(
            matches!(&prompt, Prompt::Authentication(auth) if auth.grant == Some(grant.clone()))
        );
        assert!(scoped
            .target()
            .unwrap()
            .contains("acme-prod-123456:asia-east1:orders-pg"));
        fixture.db.lock().unwrap().instance = "changed".into();
        assert!(scoped.answer(&prompt, Some("10\nfixture".into())).is_err());
        assert!(matches!(thread.join().unwrap(), Reply::Cancelled));
    });
}

#[test]
fn guarded_library_returns_current_unrelated_changes_and_refuses_a_new_target() {
    let fixture = Fixture::new();
    let read = fixture.sql.library.clone();
    let initial = Target::read(&read().unwrap(), ID).unwrap();
    let guarded = RouteAttempt::new(initial).checked_library(read);
    fixture.records.lock().unwrap().last_sync_ms = Some(42);
    assert_eq!(guarded().unwrap().last_sync_ms, Some(42));
    fixture.db.lock().unwrap().instance = "other".into();
    assert!(guarded().is_err());
}
