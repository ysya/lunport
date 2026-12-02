use super::*;
use crate::sync::{
    central::{
        api::{self, DeviceSession, DeviceState},
        credentials::DeviceIdentity,
        crypto::{wrap_keys, DeviceKeys},
        membership::{self, Enrollment, SignedMembership},
        oidc::LoginTokens,
        replica::Replica,
        trust::ControlProof,
    },
    env::Keychain,
    testkit::{TestClock, TestDevice},
};
use serde_json::{json, Value};
use std::{fs,sync::Mutex};
struct Fixture {
    first: TestDevice,
    peer: TestDevice,
    keys: VaultKeys,
    proof: ControlProof,
    rows: Vec<super::super::rekey::Version>,
    wrap: super::super::crypto::WrappedKeys,
    origin: String,
    manifest: super::super::migration::SignedMigration,
}
fn fixture(local: bool) -> Fixture {
    fixture_at(local, false)
}
fn fixture_at(local: bool, empty_minimum: bool) -> Fixture {
    fixture_legacy(local, empty_minimum, false)
}
fn fixture_legacy(local: bool, empty_minimum: bool, legacy: bool) -> Fixture {
    let (first, keys) = if legacy {
        super::super::capture_dispatch::material_ready_legacy_for_adoption_test()
    } else {
        super::super::capture_dispatch::material_ready_for_adoption_test()
    };
    let legacy_phrase = first
        .keychain
        .get(crate::sync::state::MNEMONIC_ACCOUNT)
        .unwrap()
        .map(Zeroizing::new);
    super::super::source_complete::ensure(&first.env(), &keys)
        .unwrap()
        .unwrap();
    let shown = serde_json::to_value(
        super::super::migration_journal::review::preview(&first.env(), &keys, &BTreeMap::new())
            .unwrap(),
    )
    .unwrap();
    super::super::migration_journal::review::confirm(
        &first.env(),
        &keys,
        &BTreeMap::new(),
        shown["ticket"].as_str().unwrap(),
    )
    .unwrap();
    let verified = super::super::migration_dispatch::verified_for_test(&first.env(), &keys);
    let rows = verified.loaded.plan.rows.clone();
    let manifest = verified.loaded.plan.manifest.clone();
    let first_owner = verified.loaded.plan.before().clone();
    crate::sync::testkit::private_directory(first.env().state_path.parent().unwrap());
    let prepared =
        super::super::initial_publication::prepare(&first.env(), verified, &keys).unwrap();
    crate::sync::record_import::central_stage::prepare_initial_reserved(
        &first.env(),
        &prepared,
        &keys,
    )
    .unwrap();
    crate::sync::record_import::central_stage::publish_initial(&first.env(), &prepared, &keys)
        .unwrap();
    let peer = TestDevice::new("peer", &TestClock::new());
    let env = peer.env();
    fs::create_dir_all(env.state_path.parent().unwrap()).unwrap();
    crate::sync::testkit::private_directory(env.state_path.parent().unwrap());
    let probe = record_runtime::probe_startup(&env.state_path, "peer");
    record_runtime::activate_probe(&mut peer.runtime.core.lock().unwrap(), probe).unwrap();
    if local {
        let private = crate::sync::slot_rules::test_keys::encrypted();
        let imported = crate::sync::record_keys::import_local(
            &env,
            "peer-key",
            Zeroizing::new(private),
            crate::vault::store::EntryOrigin::Imported,
        )
        .unwrap();
        let payload:crate::sync::records_v3::HostPayload=serde_json::from_value(json!({"schema":2,"alias":"peer-local-host","hostname":"synthetic.invalid","user":"fixture","port":22,"auth":"key","key_id":imported.key_id})).unwrap();
        crate::sync::record_commands::edit_records(&env, |state, now| {
            crate::sync::record_repository::create_host(
                state,
                &"a".repeat(16),
                crate::sync::records_v3::HostScope::Local,
                payload.clone(),
                now,
            )
            .map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
    }
    let device_keys = DeviceKeys::generate().unwrap();
    let id = "b".repeat(32);
    let anchor = first_owner.control.anchor.clone().unwrap();
    let enrollment = Enrollment::create(&anchor, &id, &device_keys, env.now()).unwrap();
    let chain = first_owner.control.verified_chain().unwrap();
    let mut members = chain.current().devices().clone();
    members.insert(id.clone(), device_keys.public());
    let first_session = controller::context(&first.env()).unwrap();
    let first_identity = first_session.identity.as_ref().unwrap();
    let node = SignedMembership::sign(
        chain.current().proposal(
            &first_owner.control.device.id,
            membership::Action::Add,
            Some(enrollment),
            members,
            chain.current().recovery().clone(),
            env.now(),
        ),
        &first_identity.keys,
    )
    .unwrap();
    let mut proof = first_owner.control.proof.clone().unwrap();
    proof.nodes.push(node);
    let trusted = proof.verify(&anchor, None).unwrap();
    let profile = first_owner.control.profile.profile().unwrap();
    let encoded=Zeroizing::new(json!({"version":1,"locator":profile.locator,"id":id,"keys":device_keys.encode_secret().as_str(),"credential":"e".repeat(64)}).to_string());
    peer.keychain
        .set(&profile.slot("device"), &encoded)
        .unwrap();
    let identity = Arc::new(DeviceIdentity::load(&peer.keychain, &profile, false).unwrap());
    let wrap = wrap_keys(
        &keys,
        &first_identity.keys,
        super::super::wire::WrapHeader {
            origin: anchor.origin.clone(),
            account_id: anchor.account_id.clone(),
            genesis_hash: anchor.genesis_hash.clone(),
            vault_id: first_owner.control.personal_vault.clone().unwrap(),
            key_epoch: "1".into(),
            membership_head: trusted.current().head().into(),
            author: first_owner.control.device.id.clone(),
            recipient: id.clone(),
            recipient_key: identity.keys.public().encryption,
        },
    )
    .unwrap();
    let mut control = super::super::client_state::State::new(
        first_owner.control.profile.clone(),
        anchor.account_id.clone(),
        identity.device(),
        3,
    )
    .unwrap();
    control.anchor = Some(anchor.clone());
    control.proof = Some(proof.clone());
    control.highwater = Some(trusted.highwater());
    control.personal_vault = first_owner.control.personal_vault.clone();
    control.phase = super::super::client_state::Phase::Enrolled;
    let mut owner = Workspace::new(control).unwrap();
    owner.replica = Some(
        Replica::join(
            first_owner.control.personal_vault.clone().unwrap(),
            first_owner.replica.as_ref().unwrap().creation_head.clone(),
            2,
            Checkpoint {
                epoch: 1,
                sequence: if empty_minimum { 0 } else { rows.len() as u64 },
                history_hash: if empty_minimum {
                    "0".repeat(64)
                } else {
                    rows.last()
                        .map(|r| r.history_hash.clone())
                        .unwrap_or_else(|| "0".repeat(64))
                        .clone()
                },
            },
        )
        .unwrap(),
    );
    owner.own_wraps.push(wrap.clone());
    owner.validate().unwrap();
    record_runtime::mutate_records(&env, |old| {
        let mut next = old.clone();
        next.local.central = Some(owner.clone());
        Ok(next)
    })
    .unwrap();
    let session = Arc::new(Session {
        profile: owner.control.profile.clone(),
        identity: Some(identity),
        tokens: Arc::new(LoginTokens {
            issuer: profile.issuer,
            subject: profile.subject,
            nonce: Zeroizing::new("synthetic nonce".into()),
            access: Zeroizing::new("synthetic access".into()),
            refresh: None,
            expires_in: std::time::Duration::from_secs(300),
        }),
        device: Some(DeviceSession::synthetic_for_test(
            anchor.account_id.clone(),
            DeviceState::Active,
            3,
            std::time::Duration::from_secs(300),
        )),
        device_access_denied: false,
        tokens_started: std::time::Instant::now(),
    });
    peer.runtime.core.lock().unwrap().central_session = Some(session);
    record_runtime::mutate_records(&first.env(), |state| {
        let mut next = state.clone();
        let owner = next.local.central.as_mut().unwrap();
        owner.control.proof = Some(proof.clone());
        owner.control.highwater = Some(trusted.highwater());
        owner.control.auth_epoch = 3;
        Ok(next)
    })
    .unwrap();
    first.runtime.core.lock().unwrap().central_session = Some(Arc::new(Session {
        profile: first_session.profile.clone(),
        identity: first_session.identity.clone(),
        tokens: Arc::clone(&first_session.tokens),
        device: Some(DeviceSession::synthetic_for_test(
            anchor.account_id.clone(),
            DeviceState::Active,
            3,
            std::time::Duration::from_secs(300),
        )),
        device_access_denied: false,
        tokens_started: std::time::Instant::now(),
    }));
    if legacy {
        let phrase = legacy_phrase.as_ref().unwrap();
        let parent = crate::sync::crypto::derive_account(phrase).unwrap();
        assert!(manifest
            .body
            .sources
            .iter()
            .any(|source| source.chain_id == parent.chain_id));
        peer.keychain
            .set(crate::sync::state::MNEMONIC_ACCOUNT, phrase)
            .unwrap();
        record_runtime::mutate_records(&env, |state| {
            let mut state = state.clone();
            state.account = Some(crate::sync::state_v2::AccountState::new(&parent.chain_id));
            state.relay_url = anchor.origin.clone();
            Ok(state)
        })
        .unwrap();
    }
    Fixture {
        first,
        peer,
        keys,
        proof,
        rows,
        wrap,
        origin: anchor.origin,
        manifest,
    }
}
struct Service {
    server: mockito::ServerGuard,
    rows: Arc<Mutex<Vec<super::super::rekey::Version>>>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}
fn service(f: &Fixture) -> Service {
    let mut server = mockito::Server::new();
    let rows = Arc::new(Mutex::new(f.rows.clone()));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let owner = record_runtime::snapshot(&f.peer.env())
        .unwrap()
        .0
        .local
        .central
        .unwrap();
    let vault = owner.control.personal_vault.clone().unwrap();
    let proof = f.proof.clone();
    let head = proof
        .verify(owner.control.anchor.as_ref().unwrap(), None)
        .unwrap()
        .current()
        .head()
        .to_string();
    let account = owner.control.account_id.clone();
    server.mock("GET","/v1/account").with_header("content-type","application/json").with_body(json!({"account_id":account,"device_state":"active","auth_epoch":3,"phase":"ready","proof":proof,"genesis_hash":owner.control.anchor.as_ref().unwrap().genesis_hash,"pairing_confirmation":Value::Null,"vaults":{&vault:{"epoch":1,"rekey":false}},"denied":[],"devices":[],"barrier":Value::Null}).to_string()).create();
    let data = rows.clone();
    server.mock("GET",format!("/v1/vaults/{vault}/rekey").as_str()).with_body_from_request(move|_|{let rows=data.lock().unwrap();json!({"phase":"ready","epoch":1,"sequence":rows.len().to_string(),"history_hash":rows.last().map(|r|r.history_hash.clone()).unwrap_or_else(||"0".repeat(64)),"journal":Value::Null,"commits":[]}).to_string().into_bytes()}).create();
    server
        .mock("GET", format!("/v1/vaults/{vault}/wrap").as_str())
        .with_body(serde_json::to_string(&f.wrap).unwrap())
        .create();
    let data = rows.clone();
    let h = head.clone();
    let v = vault.clone();
    server.mock("GET",format!("/v1/vaults/{vault}/metadata").as_str()).with_body_from_request(move|_|{let rows=data.lock().unwrap();json!({"vault":v,"epoch":1,"membership_head":h,"authorization_epoch":"3","phase":"ready","sequence":rows.len().to_string(),"history_hash":rows.last().map(|r|r.history_hash.clone()).unwrap_or_else(||"0".repeat(64))}).to_string().into_bytes()}).create();
    let data = rows.clone();
    let h = head.clone();
    let cost = calls.clone();
    server.mock("GET",format!("/v1/vaults/{vault}/records").as_str()).match_query(mockito::Matcher::Any).with_body_from_request(move|request|{
        cost.fetch_add(1,std::sync::atomic::Ordering::SeqCst);let url=reqwest::Url::parse(&format!("http://127.0.0.1{}",request.path_and_query())).unwrap();let since=url.query_pairs().find(|(k,_)|k=="since").unwrap().1.parse::<usize>().unwrap();
        let rows=data.lock().unwrap();json!({"records":rows.iter().skip(since).take(32).collect::<Vec<_>>(),"sequence":rows.len().to_string(),"history_hash":rows.last().map(|r|r.history_hash.clone()).unwrap_or_else(||"0".repeat(64)),"membership_head":h,"epoch":1,"phase":"ready"}).to_string().into_bytes()
    }).create();
    let data = rows.clone();
    let chain = f
        .proof
        .verify(owner.control.anchor.as_ref().unwrap(), None)
        .unwrap();
    let v = vault.clone();
    server.mock("POST",format!("/v1/vaults/{vault}/records").as_str()).with_body_from_request(move|request|{
        let body:Value=serde_json::from_slice(request.body().unwrap()).unwrap();let incoming:Vec<super::super::crypto::RecordEnvelope>=serde_json::from_value(body["records"].clone()).unwrap();let mut rows=data.lock().unwrap();let mut receipts=vec![];let mut ids=std::collections::BTreeSet::new();
        for envelope in incoming {
            assert!(ids.insert(envelope.header.record_id.clone()));chain.current().verify_write(&envelope,&v,1,&envelope.header.author).unwrap();
            let row=if let Some(prior)=rows.iter().find(|r|r.envelope.header.operation_id==envelope.header.operation_id){assert_eq!(prior.envelope,envelope);prior.clone()}else{
                let revision=rows.iter().rev().find(|r|r.envelope.header.record_id==envelope.header.record_id).map_or(0,|r|number(&r.revision,false).unwrap());assert_eq!(envelope.header.expected_revision,revision.to_string());
                let sequence=rows.len()+1;let digest=super::super::rekey::envelope_digest(&envelope).unwrap();let hash=super::super::crypto::hash(&super::super::wire::canonical(&["lunport-history-v2",&rows.last().map(|r|r.history_hash.clone()).unwrap_or_else(||"0".repeat(64)),&sequence.to_string(),&digest]).unwrap());
                let row=super::super::rekey::Version{revision:(revision+1).to_string(),sequence:sequence.to_string(),envelope,digest,history_hash:hash};rows.push(row.clone());row
            };
            receipts.push(json!({"operation_id":row.envelope.header.operation_id,"record_id":row.envelope.header.record_id,"revision":row.revision,"sequence":row.sequence,"digest":row.digest,"history_hash":row.history_hash}));
        }
        json!({"receipts":receipts,"sequence":rows.len().to_string(),"history_hash":rows.last().map(|r|r.history_hash.clone()).unwrap_or_else(||"0".repeat(64))}).to_string().into_bytes()
    }).create();
    Service {
        server,
        rows,
        calls,
    }
}
#[test]
fn approved_empty_device_reviews_and_materializes_the_existing_managed_library_then_retries_safely()
{
    let f = fixture(false);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        let prepared = migration_flow::prepare(&env, &scope).unwrap();
        assert!(prepared.review.is_some());
        assert!(
            !record_runtime::snapshot(&env)
                .unwrap()
                .0
                .local
                .central
                .unwrap()
                .control
                .cutover
        );
        let ticket = load(&env).unwrap().unwrap().state.ticket;
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        assert_eq!(
            migration_flow::advance(&env, &scope).unwrap().phase,
            "complete"
        );
        let active = record_runtime::snapshot(&env).unwrap();
        assert!(active.0.local.central.as_ref().unwrap().control.cutover);
        assert!(!active.0.local.keys.is_empty());
        assert_eq!(
            migration_flow::advance(&env, &scope).unwrap().phase,
            "complete"
        );
        assert_eq!(record_runtime::snapshot(&env).unwrap(), active);
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
    });
}
#[test]
fn approved_device_merges_its_managed_key_history_without_overwriting_the_shared_library() {
    let f = fixture(true);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let before = record_runtime::snapshot(&env).unwrap().0;
        let local = before
            .local
            .keys
            .values()
            .find(|k| k.public.name == "peer-key")
            .unwrap()
            .public
            .clone();
        let scope = Scope::from_state(&before).unwrap();
        migration_flow::prepare(&env, &scope).unwrap();
        let saved = load(&env).unwrap().unwrap();
        let ticket = saved.state.ticket.clone();
        let remote = saved
            .remote(&env)
            .unwrap()
            .verify(
                saved.owner().unwrap(),
                saved.session.identity.as_ref().unwrap(),
                None,
            )
            .unwrap();
        let plan = saved.plan(&env, &remote).unwrap();
        assert!(!plan.rows.is_empty());
        drop(saved);
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        let mut complete = false;
        for _ in 0..20 {
            if migration_flow::advance(&env, &scope).unwrap().phase == "complete" {
                complete = true;
                break;
            }
        }
        assert!(complete);
        let active = record_runtime::snapshot(&env).unwrap().0;
        assert!(active
            .local
            .keys
            .values()
            .any(|k| k.public.fingerprint == local.fingerprint));
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
        assert!(s.rows.lock().unwrap().len() > f.rows.len());
        let vault = crate::vault::store::read_vault(
            &crate::vault::store::vault_path(&env.state_path),
            &f.peer.keychain,
        )
        .unwrap();
        let key = active
            .local
            .keys
            .values()
            .find(|k| k.public.fingerprint == local.fingerprint)
            .unwrap();
        assert_eq!(
            vault.get(&key.vault_id).unwrap().unwrap().private_key,
            crate::sync::slot_rules::test_keys::encrypted()
        );
    });
}
fn prepared(f: &Fixture) -> (Scope, String) {
    let env = f.peer.env();
    let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
    assert!(migration_flow::prepare(&env, &scope)
        .unwrap()
        .review
        .is_some());
    let ticket = load(&env).unwrap().unwrap().state.ticket;
    (scope, ticket)
}
fn finish(f: &Fixture, scope: &Scope) {
    let mut last = None;
    for _ in 0..30 {
        let progress = migration_flow::advance(&f.peer.env(), scope).unwrap();
        if progress.phase == "complete" {
            return;
        }
        last = Some((progress.phase, progress.staged, progress.verified));
    }
    panic!("adoption failed to complete; last phase/staged/verified: {last:?}");
}

fn reopen(d: &TestDevice) {
    let session = controller::context(&d.env()).unwrap();
    let probe = record_runtime::probe_startup(&d.env().state_path, "reopened");
    record_runtime::activate_probe(&mut d.runtime.core.lock().unwrap(), probe).unwrap();
    d.runtime.core.lock().unwrap().central_session = Some(session);
}
fn append(
    rows: &mut Vec<super::super::rekey::Version>,
    envelope: super::super::crypto::RecordEnvelope,
) {
    let revision = rows
        .iter()
        .rev()
        .find(|r| r.envelope.header.record_id == envelope.header.record_id)
        .map_or(0, |r| number(&r.revision, false).unwrap())
        + 1;
    let sequence = rows.len() + 1;
    let digest = super::super::rekey::envelope_digest(&envelope).unwrap();
    let history_hash = super::super::crypto::hash(
        &super::super::wire::canonical(&[
            "lunport-history-v2",
            &rows
                .last()
                .map(|r| r.history_hash.clone())
                .unwrap_or_else(|| "0".repeat(64)),
            &sequence.to_string(),
            &digest,
        ])
        .unwrap(),
    );
    rows.push(super::super::rekey::Version {
        revision: revision.to_string(),
        sequence: sequence.to_string(),
        envelope,
        digest,
        history_hash,
    });
}
fn catalog_write(f: &Fixture, rows: &mut Vec<super::super::rekey::Version>, name: &str) {
    catalog_edit(f, rows, |catalog| {
        if !name.is_empty() {
            catalog.collections.retain(|c| c.id != "f".repeat(64));
            catalog.collections.push(super::super::payload::Collection {
                id: "f".repeat(64),
                name: name.into(),
            });
        }
    });
}
/// Appends the next version of the library's Catalog, the latest one after `edit`, as the first device writes it.
fn catalog_edit(
    f: &Fixture,
    rows: &mut Vec<super::super::rekey::Version>,
    edit: impl FnOnce(&mut super::super::payload::Catalog),
) {
    use super::super::payload::{Data, Identity};
    let owner = record_runtime::snapshot(&f.first.env())
        .unwrap()
        .0
        .local
        .central
        .unwrap();
    let session = controller::context(&f.first.env()).unwrap();
    let identity = session.identity.as_ref().unwrap();
    let id = Identity {
        kind: "meta".into(),
        id: "catalog".into(),
        scope: None,
    };
    let record_id = id.opaque(&f.keys).unwrap();
    let revision = rows
        .iter()
        .rev()
        .find(|r| r.envelope.header.record_id == record_id)
        .map_or(0, |r| number(&r.revision, false).unwrap());
    let anchor = owner.control.anchor.as_ref().unwrap();
    let prior = &rows
        .iter()
        .rev()
        .find(|r| r.envelope.header.record_id == record_id)
        .unwrap()
        .envelope;
    let chain = f.proof.verify(anchor, None).unwrap();
    let author = chain
        .author_at(&prior.header.membership_head, &prior.header.author)
        .unwrap();
    let plain = prior
        .verify(&author.signing)
        .unwrap()
        .open(&f.keys)
        .unwrap();
    let mut catalog = match super::super::payload::admit(&f.keys, &prior.header, &plain)
        .unwrap()
        .data
    {
        Data::Catalog(c) => c,
        _ => panic!("missing catalogue"),
    };
    edit(&mut catalog);
    let data = Data::Catalog(catalog);
    let row = super::super::crypto::seal_record(
        &f.keys,
        &identity.keys,
        super::super::wire::RecordHeader {
            origin: anchor.origin.clone(),
            account_id: anchor.account_id.clone(),
            genesis_hash: anchor.genesis_hash.clone(),
            vault_id: owner.control.personal_vault.unwrap(),
            record_id,
            key_epoch: "1".into(),
            membership_head: owner.control.highwater.unwrap().head,
            author: identity.id.clone(),
            operation_id: super::super::crypto::random_id(16).unwrap(),
            expected_revision: revision.to_string(),
            kind: "meta".into(),
            deleted: false,
        },
        &super::super::payload::encode(&id, &data).unwrap(),
    )
    .unwrap();
    append(rows, row);
}
#[test]
fn review_and_wrong_scope_or_ticket_cannot_upload_and_source_changes_block_consent() {
    let f = fixture(true);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let env = f.peer.env();
        assert_eq!(
            migration_flow::advance(&env, &scope).unwrap().phase,
            "review"
        );
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
        assert!(migration_flow::confirm(&env, &scope, &"0".repeat(64)).is_err());
        let mut other = serde_json::to_value(&scope).unwrap();
        other["account_id"] = json!("0".repeat(64));
        assert!(
            migration_flow::confirm(&env, &serde_json::from_value(other).unwrap(), &ticket)
                .is_err()
        );
        let unknown = env
            .state_path
            .parent()
            .unwrap()
            .join("sync-state.new-input");
        fs::write(&unknown, b"SYNTHETIC-PRIVATE-SENTINEL").unwrap();
        let error = migration_flow::confirm(&env, &scope, &ticket)
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("SYNTHETIC-PRIVATE-SENTINEL"));
        assert!(!load(&env).unwrap().unwrap().state.accepted);
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
        fs::remove_file(unknown).unwrap();
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        reopen(&f.peer);
        finish(&f, &scope);
    });
}
#[test]
fn staged_and_vault_published_adoptions_resume_after_a_cold_reopen() {
    use crate::sync::record_import::{with_test_step, PublishStep};
    for stop in [PublishStep::VaultStaged, PublishStep::VaultSaved] {
        let f = fixture(false);
        let s = service(&f);
        api::with_test_transport(&f.origin, &s.server.url(), || {
            let (scope, ticket) = prepared(&f);
            migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
            let stopped = with_test_step(
                move |step| if step == stop { Err(invalid()) } else { Ok(()) },
                || migration_flow::advance(&f.peer.env(), &scope),
            );
            assert!(stopped.is_err());
            assert!(
                !record_runtime::snapshot(&f.peer.env())
                    .unwrap()
                    .0
                    .local
                    .central
                    .unwrap()
                    .control
                    .cutover
            );
            reopen(&f.peer);
            finish(&f, &scope);
            assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
        });
    }
}
#[test]
fn publication_rechecks_live_metadata_after_staging_even_with_a_verified_history() {
    use crate::sync::record_import::{with_test_step, PublishStep};
    use std::sync::atomic::{AtomicBool, Ordering};
    let f = fixture(false);
    let mut s = service(&f);
    let changed = Arc::new(AtomicBool::new(false));
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let env = f.peer.env();
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        let source = fs::read(&env.state_path).unwrap();
        let vault_path = crate::vault::store::vault_path(&env.state_path);
        let original_vault = fs::read(&vault_path).ok();
        let owner = record_runtime::snapshot(&env).unwrap().0.local.central.unwrap();
        let vault = owner.control.personal_vault.unwrap();
        let head = f.proof.verify(owner.control.anchor.as_ref().unwrap(), None)
            .unwrap().current().head().to_string();
        let data = s.rows.clone();
        let state = changed.clone();
        let metadata = s.server.mock("GET", format!("/v1/vaults/{vault}/metadata").as_str())
            .expect_at_least(2)
            .with_body_from_request(move |_| {
                let rows = data.lock().unwrap();
                json!({
                    "vault": vault, "epoch": 1, "membership_head": head,
                    "authorization_epoch": "3",
                    "phase": if state.load(Ordering::SeqCst) { "rekey" } else { "ready" },
                    "sequence": rows.len().to_string(),
                    "history_hash": rows.last().map(|r| r.history_hash.clone())
                        .unwrap_or_else(|| "0".repeat(64))
                }).to_string().into_bytes()
            }).create();
        let state = changed.clone();
        assert!(with_test_step(move |step| {
            if step == PublishStep::VaultStaged {
                state.store(true, Ordering::SeqCst);
            }
            Ok(())
        }, || migration_flow::advance(&env, &scope)).is_err());
        assert!(changed.load(Ordering::SeqCst));
        metadata.assert();
        assert_eq!(fs::read(&env.state_path).unwrap(), source);
        assert_eq!(fs::read(&vault_path).ok(), original_vault);
        assert!(!record_runtime::snapshot(&env).unwrap().0.local.central.unwrap().can_upload());
        assert!(env.state_path.parent().unwrap().join("imports")
            .join(load(&env).unwrap().unwrap().state.operation).exists());
        changed.store(false, Ordering::SeqCst);
        finish(&f, &scope);
        assert!(record_runtime::snapshot(&env).unwrap().0.local.central.unwrap().can_upload());
        assert_eq!(*s.rows.lock().unwrap(), f.rows);
    });
}
#[test]
fn empty_reserved_stage_is_recovered_but_unknown_contents_are_retained() {
    let f = fixture(false);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        use crate::sync::record_import::{with_test_step, PublishStep};
        assert!(with_test_step(
            |step| if step == PublishStep::JournalPrepared {
                Err(invalid())
            } else {
                Ok(())
            },
            || migration_flow::advance(&f.peer.env(), &scope)
        )
        .is_err());
        let loaded = load(&f.peer.env()).unwrap().unwrap();
        let op = loaded.state.operation;
        let root = f.peer.env().state_path.parent().unwrap().join("imports");
        let dir = root.join(op);
        fs::remove_file(dir.join("journal.json")).unwrap();
        for p in [&root, &dir] {
            crate::sync::testkit::private_directory(p);
        }
        let unknown = dir.join("unrecognized-source");
        fs::write(&unknown, b"SYNTHETIC-RETAINED").unwrap();
        assert!(migration_flow::advance(&f.peer.env(), &scope).is_err());
        assert_eq!(fs::read(&unknown).unwrap(), b"SYNTHETIC-RETAINED");
        fs::remove_file(unknown).unwrap();
        finish(&f, &scope);
    });
}
#[test]
fn a_lost_state_saved_response_preserves_later_active_edits() {
    use crate::sync::record_import::{with_test_step, PublishStep};
    let f = fixture(false);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        assert!(with_test_step(
            |step| if step == PublishStep::StateSaved {
                Err(invalid())
            } else {
                Ok(())
            },
            || migration_flow::advance(&f.peer.env(), &scope)
        )
        .is_err());
        let env = f.peer.env();
        assert!(
            record_runtime::snapshot(&env)
                .unwrap()
                .0
                .local
                .central
                .unwrap()
                .control
                .cutover
        );
        record_runtime::mutate_records(&env, |state| {
            let mut next = state.clone();
            next.device_name = "later active device edit".into();
            Ok(next)
        })
        .unwrap();
        let later = record_runtime::snapshot(&env).unwrap().0;
        let vault = fs::read(crate::vault::store::vault_path(&env.state_path)).unwrap();
        reopen(&f.peer);
        finish(&f, &scope);
        assert_eq!(record_runtime::snapshot(&env).unwrap().0, later);
        assert_eq!(
            fs::read(crate::vault::store::vault_path(&env.state_path)).unwrap(),
            vault
        );
    });
}
#[test]
fn a_concurrent_foreign_catalog_edit_is_kept_by_the_reviewed_additive_merge() {
    let f = fixture(true);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        catalog_write(&f, &mut s.rows.lock().unwrap(), "A concurrent collection");
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert!(state.spaces.contains_key(&"f".repeat(64)));
        let projected = super::super::projection::Plan::current(
            state.local.central.as_ref().unwrap().clone(),
            &f.keys,
        )
        .unwrap();
        assert!(projected.rows().values().any(|r|matches!(&r.data,super::super::projection::PublicData::Catalog(c) if c.collections.iter().any(|v|v.id=="f".repeat(64)&&v.name=="A concurrent collection"))));
        assert!(state
            .local
            .keys
            .values()
            .any(|k| k.public.name == "peer-key"));
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
    });
}
#[test]
fn large_history_is_bounded_and_continues_without_an_archive_for_every_page() {
    let f = fixture(false);
    let s = service(&f);
    {
        let mut rows = s.rows.lock().unwrap();
        for _ in 0..920 {
            catalog_write(&f, &mut rows, "");
        }
    }
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        let first = migration_flow::prepare(&env, &scope).unwrap();
        assert!(first.review.is_none());
        assert!(f.peer.runtime.core.lock().unwrap().central_poll.requests <= 32);
        let directory = env
            .state_path
            .parent()
            .unwrap()
            .join("central-source-archives");
        let entries = fs::read_dir(&directory).unwrap().count();
        f.peer.runtime.core.lock().unwrap().adoption_read = None;
        let mut review = None;
        for _ in 0..4 {
            let next = migration_flow::prepare(&env, &scope).unwrap();
            if next.review.is_some() {
                review = next.review;
                break;
            }
        }
        assert!(review.is_some());
        assert_eq!(fs::read_dir(directory).unwrap().count(), entries + 2); // Two immutable frames share the original operation marker.
        assert!(s.calls.load(std::sync::atomic::Ordering::SeqCst) > 32);
    });
}
fn add_host(d: &TestDevice, id: &str, alias: &str) {
    let payload:crate::sync::records_v3::HostPayload=serde_json::from_value(json!({"schema":2,"alias":alias,"hostname":"synthetic.invalid","user":"fixture","port":22,"auth":"password"})).unwrap();
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        crate::sync::record_repository::create_host(
            state,
            id,
            crate::sync::records_v3::HostScope::Local,
            payload.clone(),
            now,
        )
        .map_err(|_| invalid())
    })
    .unwrap();
}
#[test]
fn both_devices_use_ordinary_rounds_for_later_edits_and_received_managed_material() {
    let f = fixture(false);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        add_host(&f.first, &"1".repeat(16), "from-first");
        super::super::round::sync_once(&f.first.env()).unwrap();
        super::super::round::sync_once(&f.peer.env()).unwrap();
        assert!(record_runtime::snapshot(&f.peer.env())
            .unwrap()
            .0
            .local
            .hosts
            .values()
            .any(|h| h.record.payload["alias"] == "from-first"));
        add_host(&f.peer, &"2".repeat(16), "from-peer");
        super::super::round::sync_once(&f.peer.env()).unwrap();
        super::super::round::sync_once(&f.first.env()).unwrap();
        assert!(record_runtime::snapshot(&f.first.env())
            .unwrap()
            .0
            .local
            .hosts
            .values()
            .any(|h| h.record.payload["alias"] == "from-peer"));
        let (state, generation) = record_runtime::snapshot(&f.peer.env()).unwrap();
        let invocation = crate::sync::record_import::central_local::invocation(&state)
            .unwrap()
            .with_generation(generation);
        let receipt = crate::sync::record_keys::import_local_scoped(
            &f.peer.env(),
            "later-key",
            Zeroizing::new(crate::sync::slot_rules::test_keys::plain()),
            crate::vault::store::EntryOrigin::Imported,
            Some(&invocation),
        )
        .unwrap();
        super::super::round::sync_once(&f.peer.env()).unwrap();
        super::super::round::sync_once(&f.first.env()).unwrap();
        let received = record_runtime::snapshot(&f.first.env())
            .unwrap()
            .0
            .local
            .keys[&receipt.key_id]
            .clone();
        let vault = crate::vault::store::read_vault(
            &crate::vault::store::vault_path(&f.first.env().state_path),
            &f.first.keychain,
        )
        .unwrap();
        assert_eq!(
            vault.get(&received.vault_id).unwrap().unwrap().private_key,
            crate::sync::slot_rules::test_keys::plain()
        );
    });
}
#[test]
fn corrupt_ciphertext_cannot_activate_or_become_a_saved_verified_read() {
    let f = fixture(false);
    let s = service(&f);
    s.rows.lock().unwrap()[0].digest = "0".repeat(64);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        assert!(migration_flow::prepare(&env, &scope).is_err());
        let loaded = load(&env).unwrap().unwrap();
        assert!(loaded.state.remote.is_none());
        assert!(!loaded.state.accepted);
        assert!(
            !record_runtime::snapshot(&env)
                .unwrap()
                .0
                .local
                .central
                .unwrap()
                .control
                .cutover
        );
        assert!(!crate::vault::store::vault_path(&env.state_path).exists());
        *s.rows.lock().unwrap() = f.rows[..f.rows.len() - 1].to_vec();
        assert!(migration_flow::prepare(&env, &scope).is_err()); // Below the approved out-of-band minimum.
        *s.rows.lock().unwrap() = f.rows.clone();
        let repaired = migration_flow::prepare(&env, &scope).unwrap();
        assert!(repaired.review.is_some());
    });
}
#[test]
fn an_enrolled_peer_can_adopt_a_later_epoch_only_with_the_verified_original_source_extension() {
    use super::super::{
        active_read::Snapshot,
        recovery_read::{EpochBundle, HistoryPage, RecoveryVault},
        recovery_revalidation::Bridge,
    };
    for legacy in [false, true] {
        let f = fixture_legacy(false, false, legacy);
        let env = f.peer.env();
        let source = record_runtime::snapshot(&env).unwrap().0;
        let owner = source.local.central.as_ref().unwrap();
        let first = controller::context(&f.first.env()).unwrap();
        let identity = first.identity.as_ref().unwrap();
        let chain = f
            .proof
            .verify(owner.control.anchor.as_ref().unwrap(), None)
            .unwrap();
        let zero = Checkpoint {
            epoch: 1,
            sequence: 0,
            history_hash: "0".repeat(64),
        };
        let checkpoint = Checkpoint {
            epoch: 1,
            sequence: f.rows.len() as u64,
            history_hash: f
                .rows
                .last()
                .map(|r| r.history_hash.clone())
                .unwrap_or_else(|| "0".repeat(64))
                .clone(),
        };
        let plan = super::super::rekey::prepare(
            &chain,
            &identity.id,
            &identity.keys,
            owner.control.personal_vault.as_ref().unwrap(),
            3,
            &f.keys,
            &checkpoint,
            &zero,
            &f.rows,
        )
        .unwrap();
        let peer = controller::context(&env).unwrap();
        let peer_identity = peer.identity.as_ref().unwrap();
        let wrap = plan
            .wraps
            .iter()
            .find(|w| w.header.recipient == peer_identity.id)
            .unwrap()
            .clone();
        let snapshot = Snapshot {
            membership_head: chain.current().head().into(),
            auth_epoch: 3,
            vault: RecoveryVault {
                vault: owner.control.personal_vault.clone().unwrap(),
                epoch: 2,
                phase: "ready".into(),
                wrap,
                committed: Some(EpochBundle {
                    manifest: plan.manifest.clone(),
                    wraps: plan.wraps.clone(),
                }),
                commits: vec![plan.manifest.clone()],
                sequence: plan.rows.len().to_string(),
                history_hash: plan
                    .rows
                    .last()
                    .map(|r| r.history_hash.clone())
                    .unwrap_or_else(|| "0".repeat(64))
                    .clone(),
            },
        };
        let page = HistoryPage {
            records: plan.rows,
            sequence: snapshot.vault.sequence.clone(),
            history_hash: snapshot.vault.history_hash.clone(),
            membership_head: snapshot.membership_head.clone(),
            epoch: 2,
            phase: "ready".into(),
        };
        let transcript = Transcript {
            snapshot,
            proof: f.proof.clone(),
            bridges: vec![Bridge {
                epoch: 2,
                digests: f
                    .rows
                    .iter()
                    .map(|r| super::super::rekey::SourceDigest {
                        sequence: r.sequence.clone(),
                        digest: r.digest.clone(),
                    })
                    .collect(),
            }],
            pages: vec![page],
        };
        let read = transcript.verify(owner, peer_identity, None).unwrap();
        assert!(read.epoch_acceptance().is_some());
        // Check every independently retained hash, including lower forks under a valid stronger floor.
        Package::require_historical_prefixes(
            &read,
            &transcript,
            std::slice::from_ref(&checkpoint),
            &[],
        )
        .unwrap();
        let earlier = &f.rows[0];
        let fork = Checkpoint {
            epoch: 1,
            sequence: earlier.sequence.parse().unwrap(),
            history_hash: "f".repeat(64),
        };
        assert!(Package::require_historical_prefixes(
            &read,
            &transcript,
            &[checkpoint.clone(), fork],
            &[]
        )
        .is_err());
        let control = captured::ControlMinimum {
            highwater: read.chain().highwater(),
            auth_epoch: read.auth_epoch(),
        };
        Package::require_historical_prefixes(
            &read,
            &transcript,
            &[],
            std::slice::from_ref(&control),
        )
        .unwrap();
        let mut wrong = control.clone();
        wrong.highwater.head = "f".repeat(64);
        assert!(Package::require_historical_prefixes(
            &read,
            &transcript,
            &[],
            &[control.clone(), wrong]
        )
        .is_err());
        let mut later = control;
        later.auth_epoch += 1;
        assert!(
            Package::require_historical_prefixes(&read, &transcript, &[], &[later]).is_err()
        );

        if legacy {
            let evidence: legacy::Evidence = serde_json::from_value(
                json!({"version":1,"proof":f.proof,"status":retired_status(&f)}),
            )
            .unwrap();
            evidence.require_read(&read, &transcript).unwrap();
            let mut manifest = f.manifest.clone();
            manifest.body.target_history_hash = "f".repeat(64);
            manifest =
                super::super::migration::SignedMigration::sign(manifest.body, &identity.keys)
                    .unwrap();
            let mut status = retired_status(&f);
            status["manifest"] = serde_json::to_value(&manifest).unwrap();
            status["manifest_digest"] = manifest.digest().unwrap().into();
            status["history_hash"] = "f".repeat(64).into();
            let forged: legacy::Evidence =
                serde_json::from_value(json!({"version":1,"proof":f.proof,"status":status}))
                    .unwrap();
            assert!(forged.require_read(&read, &transcript).is_err());
        }
        let candidate = Candidate::adopt(
            &source,
            &read,
            &"c".repeat(64),
            env.now(),
            &BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
        assert!(!candidate.delta().required_material().is_empty());
        candidate
            .shadow()
            .local
            .central
            .as_ref()
            .unwrap()
            .validate()
            .unwrap();
        let mut forged = transcript;
        forged.bridges.clear();
        assert!(forged.verify(owner, peer_identity, None).is_err());
    }
}
struct StateWriteFault<'a> {
    inner: &'a crate::sync::testkit::MemKeychain,
    role: String,
    field: &'static str,
    after: bool,
    armed: std::sync::atomic::AtomicBool,
}
impl Keychain for StateWriteFault<'_> {
    fn get_noninteractive(&self, role: &str) -> Result<Option<String>, AppError> {
        self.inner.get_noninteractive(role)
    }
    fn set_noninteractive(&self, role: &str, value: &str) -> Result<(), AppError> {
        self.set(role, value)
    }
    fn get(&self, role: &str) -> Result<Option<String>, AppError> {
        self.inner.get(role)
    }
    fn set(&self, role: &str, value: &str) -> Result<(), AppError> {
        let fail = role == self.role
            && serde_json::from_str::<Value>(value).is_ok_and(|v| v[self.field].is_object())
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst);
        if fail && !self.after {
            return Err(invalid());
        }
        self.inner.set(role, value)?;
        if fail {
            return Err(invalid());
        }
        Ok(())
    }
    fn delete(&self, role: &str) -> Result<(), AppError> {
        self.inner.delete(role)
    }
}
fn archive_bytes(env: &SyncEnv) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
    fs::read_dir(
        env.state_path
            .parent()
            .unwrap()
            .join("central-source-archives"),
    )
    .unwrap()
    .map(|e| {
        let e = e.unwrap();
        (e.file_name(), fs::read(e.path()).unwrap())
    })
    .collect()
}
#[test]
fn archive_attachment_uncertainty_recovers_the_same_remote_plan_and_final_ciphertext() {
    for field in ["legacy", "remote", "plan", "final_read"] {
        for after in [false, true] {
            let f = fixture_legacy(false, false, field == "legacy");
            let mut s = service(&f);
            let _retirement =
                (field == "legacy").then(|| migration_status_mock(&mut s, &f, retired_status(&f)));
            api::with_test_transport(&f.origin, &s.server.url(), || {
                let owner = record_runtime::snapshot(&f.peer.env())
                    .unwrap()
                    .0
                    .local
                    .central
                    .unwrap();
                let fault = StateWriteFault {
                    inner: &f.peer.keychain,
                    role: role(&owner).unwrap(),
                    field,
                    after,
                    armed: std::sync::atomic::AtomicBool::new(true),
                };
                let mut env = f.peer.env();
                env.keychain = &fault;
                let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
                if field == "final_read" {
                    let prepared = migration_flow::prepare(&env, &scope).unwrap();
                    assert!(prepared.review.is_some());
                    let ticket = load(&env).unwrap().unwrap().state.ticket;
                    migration_flow::confirm(&env, &scope, &ticket).unwrap();
                    assert!(migration_flow::advance(&env, &scope).is_err());
                } else {
                    assert!(migration_flow::prepare(&env, &scope).is_err());
                }
                assert!(!fault.armed.load(std::sync::atomic::Ordering::SeqCst));
                let captured = archive_bytes(&env);
                reopen(&f.peer);
                if field != "final_read" {
                    let (scope, ticket) = prepared(&f);
                    migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
                    finish(&f, &scope);
                } else {
                    finish(&f, &scope);
                }
                let latest = archive_bytes(&f.peer.env());
                for (path, bytes) in captured {
                    assert_eq!(latest.get(&path), Some(&bytes));
                }
                assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
            });
        }
    }
}

#[test]
fn catalog_rebase_after_partial_acceptance_keeps_all_previously_sent_ciphertext() {
    let f = fixture(true);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        assert_eq!(
            migration_flow::advance(&f.peer.env(), &scope)
                .unwrap()
                .phase,
            "staging"
        );
        let sent = s.rows.lock().unwrap().clone();
        assert!(sent.len() > f.rows.len());
        catalog_write(
            &f,
            &mut s.rows.lock().unwrap(),
            "Concurrent later collection",
        );
        finish(&f, &scope);
        assert!(s.rows.lock().unwrap().starts_with(&sent));
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert!(state.spaces.contains_key(&"f".repeat(64)));
        let host = state
            .spaces
            .values()
            .flat_map(|s| s.records.values())
            .find(|h| h.record.payload["alias"] == "peer-local-host")
            .unwrap();
        let key = host.record.payload["key_id"].as_str().unwrap();
        assert_eq!(state.local.keys[key].public.name, "peer-key");
    });
}
#[test]
fn approved_peer_waits_without_capturing_local_data_until_the_first_library_is_published() {
    let f = fixture_at(false, true);
    let s = service(&f);
    s.rows.lock().unwrap().clear();
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        let waiting = migration_flow::prepare(&env, &scope).unwrap();
        assert_eq!(waiting.progress.phase, "waiting");
        assert!(waiting.review.is_none());
        assert!(load(&env).unwrap().is_none());
        assert!(!env
            .state_path
            .parent()
            .unwrap()
            .join("central-source-archives")
            .exists());
        add_host(&f.peer, &"3".repeat(16), "added-while-waiting");
        *s.rows.lock().unwrap() = f.rows.clone();
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&env).unwrap().0;
        assert!(state
            .spaces
            .values()
            .flat_map(|s| s.records.values())
            .any(|r| r.record.payload["alias"] == "added-while-waiting"));
    });
}

fn retired_status(f: &Fixture) -> Value {
    json!({"manifest": f.manifest, "manifest_digest": f.manifest.digest().unwrap(), "phase":"retired", "staged": f.manifest.body.target_sequence, "history_hash": f.manifest.body.target_history_hash, "retired": f.manifest.body.sources.len().to_string()})
}
fn migration_status_mock(s: &mut Service, f: &Fixture, status: Value) -> mockito::Mock {
    let vault = &f.manifest.body.vault_id;
    s.server
        .mock("GET", format!("/v1/vaults/{vault}/migration").as_str())
        .with_body(status.to_string())
        .create()
}
#[test]
fn retired_legacy_source_peer_preserves_local_edits_and_originals_across_review_and_cold_reentry() {
    use crate::sync::record::{record_key, LocalRecord, Record, RecordKind};
    let f = fixture_legacy(true, false, true);
    let parent = f.manifest.body.sources[0].chain_id.clone();
    // This retained/local draft has never reached the frozen parent snapshot.
    // Additive joining must preserve it without treating it as a remote update.
    record_runtime::mutate_records(&f.peer.env(), |state| {
        let mut state = state.clone();
        // Local hosts and managed material were already created by the fixture.
        state.account.as_mut().unwrap().records.insert(
            record_key(RecordKind::Meta, crate::sync::record::ACCOUNT_META_ID),
            LocalRecord {
                record: Record {
                    kind: RecordKind::Meta,
                    id: crate::sync::record::ACCOUNT_META_ID.into(),
                    version: 1,
                    updated_at_ms: 1,
                    device_id: state.device_id.clone(),
                    deleted: false,
                    payload: json!({"schema_version":3,"created_by_app_version":"synthetic"}),
                },
                seq: 0,
                dirty: true,
            },
        );
        Ok(state)
    })
    .unwrap();
    let mut s = service(&f);
    let status = migration_status_mock(&mut s, &f, retired_status(&f));
    let before = record_runtime::snapshot(&f.peer.env()).unwrap().0;
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        assert_eq!(s.rows.lock().unwrap().as_slice(), f.rows.as_slice());
        let archives = archive_bytes(&f.peer.env());
        let loaded = load(&f.peer.env()).unwrap().unwrap();
        assert!(loaded.state.legacy.is_some());
        assert!(loaded.legacy_evidence(&f.peer.env()).unwrap().is_some());
        drop(loaded);
        reopen(&f.peer);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let active = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert!(active.local.central.as_ref().unwrap().control.cutover);
        assert_ne!(active.account.as_ref().unwrap().chain_id, parent);
        let local_key = before
            .local
            .keys
            .values()
            .find(|key| key.public.name == "peer-key")
            .unwrap();
        assert!(active
            .local
            .keys
            .values()
            .any(|key| key.public.fingerprint == local_key.public.fingerprint));
        assert!(active
            .spaces
            .values()
            .flat_map(|space| space.records.values())
            .any(|host| host.record.payload["alias"] == "peer-local-host"));
        let latest = archive_bytes(&f.peer.env());
        for (path, bytes) in archives {
            assert_eq!(latest.get(&path), Some(&bytes));
        }
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
        assert_eq!(before.account.as_ref().unwrap().chain_id, parent);
    });
    status.assert();
}
#[test]
fn incomplete_retirement_wrong_source_or_missing_original_target_blocks_before_local_capture() {
    for case in [
        "phase",
        "retired",
        "signature",
        "source",
        "floor",
        "origin",
        "target",
    ] {
        let f = fixture_legacy(false, false, true);
        let mut s = service(&f);
        let mut status = retired_status(&f);
        match case {
            "phase" => status["phase"] = "committed".into(),
            "retired" => status["retired"] = "0".into(),
            "signature" => status["manifest"]["signature"] = "AAAA".into(),
            "source" => {
                let session = controller::context(&f.first.env()).unwrap();
                let mut manifest = f.manifest.clone();
                manifest.body.sources[0].chain_id = "f".repeat(64);
                let manifest = super::super::migration::SignedMigration::sign(
                    manifest.body,
                    &session.identity.as_ref().unwrap().keys,
                )
                .unwrap();
                status["manifest_digest"] = manifest.digest().unwrap().into();
                status["manifest"] = serde_json::to_value(manifest).unwrap();
            }
            "origin" => {
                record_runtime::mutate_records(&f.peer.env(), |state| {
                    let mut state = state.clone();
                    state.relay_url = "https://other.invalid".into();
                    Ok(state)
                })
                .unwrap();
            }
            "floor" => {
                record_runtime::mutate_records(&f.peer.env(), |state| {
                    let mut state = state.clone();
                    state.account.as_mut().unwrap().cursor_seq = 2;
                    Ok(state)
                })
                .unwrap();
            }
            _ => {
                s.rows.lock().unwrap().clear();
            }
        }
        let _m = migration_status_mock(&mut s, &f, status);
        let before = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        let env = f.peer.env();
        let scope = Scope::from_state(&before).unwrap();
        api::with_test_transport(&f.origin, &s.server.url(), || {
            if case == "target" {
                assert_eq!(
                    migration_flow::prepare(&env, &scope)
                        .unwrap()
                        .progress
                        .phase,
                    "waiting"
                );
            } else {
                assert!(migration_flow::prepare(&env, &scope).is_err(), "{case}");
            }
            assert!(load(&env).unwrap().is_none());
            assert_eq!(record_runtime::snapshot(&env).unwrap().0, before);
        });
    }
}

fn captured_frames(device: &TestDevice) -> Vec<(Receipt, Zeroizing<Vec<u8>>)> {
    let files = super::super::migration_files::Files::capture(&device.env(), None).unwrap();
    super::super::source_archive::captured::read_all(&files.bytes, &device.keychain)
        .unwrap()
        .frames
}
#[test]
fn captured_adoption_plan_is_verified_without_network_calls_consent_or_publication() {
    let f = fixture(true);
    let service = service(&f);
    api::with_test_transport(&f.origin, &service.server.url(), || {
        let _ = prepared(&f);
        let saved = load(&f.peer.env()).unwrap().unwrap();
        let source = saved.state.source.receipt();
        let identity = saved.session.identity.as_ref().unwrap();
        let frames = captured_frames(&f.peer);
        let before = record_runtime::snapshot(&f.peer.env()).unwrap();
        let files = archive_bytes(&f.peer.env());
        let calls = service.calls.load(std::sync::atomic::Ordering::SeqCst);
        let captured = captured::read_group(source, &frames, identity).unwrap();
        assert_eq!(captured.package.state, saved.package.state);
        assert!(captured
            .history
            .into_rows()
            .iter()
            .any(|(_, data)| matches!(data, super::super::payload::Data::Key(_))));
        assert!(captured
            .floors
            .iter()
            .any(|floor| floor.sequence == f.rows.len() as u64));
        assert_eq!(captured.admitted.len(), 3);
        let mut duplicate: Vec<_> = frames
            .iter()
            .map(|(r, b)| (r.clone(), Zeroizing::new(b.to_vec())))
            .collect();
        let repeated = duplicate
            .iter()
            .find(|(_, b)| b.starts_with(b"LPADOPT1"))
            .unwrap();
        duplicate.push((repeated.0.clone(), Zeroizing::new(repeated.1.to_vec())));
        assert!(captured::read_group(source, &duplicate, identity).is_err());
        let mut gap: Vec<_> = frames
            .iter()
            .map(|(r, b)| (r.clone(), Zeroizing::new(b.to_vec())))
            .collect();
        let first = gap
            .iter()
            .enumerate()
            .filter(|(_, (_, b))| b.starts_with(b"LPADOPT1"))
            .min_by_key(|(_, (r, _))| r.next_ordinal().unwrap())
            .unwrap()
            .0;
        gap.remove(first);
        assert!(captured::read_group(source, &gap, identity).is_err());

        let wrong = controller::context(&f.first.env()).unwrap();
        assert!(
            captured::read_group(source, &frames, wrong.identity.as_ref().unwrap()).is_err()
        );
        assert_eq!(record_runtime::snapshot(&f.peer.env()).unwrap(), before);
        assert_eq!(archive_bytes(&f.peer.env()), files);
        assert_eq!(
            service.calls.load(std::sync::atomic::Ordering::SeqCst),
            calls
        );
        assert!(!saved.state.accepted);
    });
}
#[test]
fn captured_adoption_rebase_and_final_read_retain_all_versions_and_stronger_checkpoints() {
    let f = fixture(true);
    let service = service(&f);
    api::with_test_transport(&f.origin, &service.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let saved = load(&f.peer.env()).unwrap().unwrap();
        let source = saved.state.source.receipt().clone();
        let identity = Arc::clone(saved.session.identity.as_ref().unwrap());
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        assert_eq!(
            migration_flow::advance(&f.peer.env(), &scope)
                .unwrap()
                .phase,
            "staging"
        );
        catalog_write(
            &f,
            &mut service.rows.lock().unwrap(),
            "Captured concurrent collection",
        );
        finish(&f, &scope);
        let frames = captured_frames(&f.peer);
        let before = record_runtime::snapshot(&f.peer.env()).unwrap();
        let files = archive_bytes(&f.peer.env());
        let calls = service.calls.load(std::sync::atomic::Ordering::SeqCst);
        let captured = captured::read_group(&source, &frames, &identity).unwrap();
        assert!(captured
            .floors
            .iter()
            .any(|floor| floor.sequence == service.rows.lock().unwrap().len() as u64));
        let history = captured.history.into_rows();
        assert!(history
            .iter()
            .any(|(_, data)| matches!(data, super::super::payload::Data::Key(_))));
        assert!(history.iter().any(|(_,data)|matches!(data,super::super::payload::Data::Catalog(c) if c.collections.iter().any(|c|c.name=="Captured concurrent collection"))));
        assert_eq!(record_runtime::snapshot(&f.peer.env()).unwrap(), before);
        assert_eq!(archive_bytes(&f.peer.env()), files);
        assert_eq!(
            service.calls.load(std::sync::atomic::Ordering::SeqCst),
            calls
        );
    });
}

fn historical_inputs(f: &Fixture, base: &Package) -> Package {
    use super::super::{
        inventory_keys::Capture, migration_files::Files, migration_materials::Materials,
        migration_sources::Sources,
    };
    let env = f.peer.env();
    let files = Files::capture(&env, None).unwrap();
    let observer = Capture::new(&f.peer.keychain);
    drop(
        Materials::from_files(&base.state, &f.keys, &files, &observer, &BTreeMap::new())
            .unwrap(),
    );
    drop(source_archive::captured::read_all(&files.bytes, &observer).unwrap());
    Package::assemble(
        &base.state,
        env.state_path.file_name().unwrap().to_str().unwrap(),
        files,
        Sources::decode_local(&base.sources.encode_local().unwrap(), &base.state).unwrap(),
        observer.finish().unwrap(),
    )
    .unwrap()
}
#[test]
fn signed_historical_snapshot_restores_without_old_device_identity_and_binds_every_original_input(
) {
    use super::super::{
        inventory_keys::Capture, migration_files::Files, migration_materials::Materials,
        migration_sources::Sources,
    };
    let f = fixture(true);
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (_scope, _ticket) = prepared(&f);
        let loaded = load(&f.peer.env()).unwrap().unwrap();
        let owner = loaded.owner().unwrap().clone();
        let files = Files::capture(&f.peer.env(), None).unwrap();
        let observer = Capture::new(&f.peer.keychain);
        drop(
            Materials::from_files(
                &loaded.package.state,
                &f.keys,
                &files,
                &observer,
                &BTreeMap::new(),
            )
            .unwrap(),
        );
        drop(source_archive::captured::read_all(&files.bytes, &observer).unwrap());
        let mut package = Package::assemble(
            &loaded.package.state,
            f.peer
                .env()
                .state_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
            files,
            Sources::decode_local(
                &loaded.package.sources.encode_local().unwrap(),
                &loaded.package.state,
            )
            .unwrap(),
            observer.finish().unwrap(),
        )
        .unwrap();
        assert!(package
            .structured_history(&f.keys, &BTreeMap::new())
            .is_err());
        let identity = loaded.session.identity.as_ref().unwrap();
        let calls = s.calls.load(std::sync::atomic::Ordering::SeqCst);
        let originals = archive_bytes(&f.peer.env());
        package
            .capture_historical_snapshots(
                identity,
                &|before| {
                    DeviceIdentity::load_selected(
                        &f.peer.keychain,
                        &before.control.profile.profile()?,
                        before.identity_slot.as_deref(),
                        false,
                    )
                },
                &f.keys,
                &BTreeMap::new(),
            )
            .unwrap();
        let floors = package.historical_floors().unwrap();
        assert!(floors.iter().any(|p| p.sequence == f.rows.len() as u64));
        let bytes = package.encode_local().unwrap();
        assert_eq!(&bytes[..8], b"LPSRCPK3");
        let archived = {
            let env = f.peer.env();
            let life = env.runtime.lifecycle.lock().unwrap();
            package.archive(&env, &life, &owner, 20).unwrap()
        };
        let older_operation = archived.receipt().operation().to_owned();
        let mut outer = historical_inputs(&f, &package);
        // The already signed nested capsule supplies this proof; no old identity lookup is needed.
        outer
            .capture_historical_snapshots(
                identity,
                &|_| Err(invalid()),
                &f.keys,
                &BTreeMap::new(),
            )
            .unwrap();
        let bytes = outer.encode_local().unwrap();
        let archived = {
            let env = f.peer.env();
            let life = env.runtime.lifecycle.lock().unwrap();
            outer.archive(&env, &life, &owner, 21).unwrap()
        };
        drop(outer);
        f.peer
            .keychain
            .delete(
                &owner
                    .control
                    .profile
                    .profile()
                    .unwrap()
                    .slot(&format!("source-archive-{older_operation}")),
            )
            .unwrap();
        let receipt_json = serde_json::to_string(archived.receipt()).unwrap();
        assert!(!receipt_json.contains("PRIVATE KEY"));
        // The older operation key also disappears; the new capsule contains its captured decryptor.
        f.peer
            .keychain
            .delete(&owner.control.profile.profile().unwrap().slot(&format!(
                "source-archive-{}",
                loaded.state.source.receipt().operation()
            )))
            .unwrap();

        let profile = owner.control.profile.profile().unwrap();
        let role = identity.slot(&profile, "device").unwrap();
        f.peer.keychain.delete(&role).unwrap();
        assert!(DeviceIdentity::load_selected(
            &f.peer.keychain,
            &profile,
            owner.identity_slot.as_deref(),
            false
        )
        .is_err());
        drop(package);
        let mut restored =
            Package::restore(&f.peer.env(), &profile, archived.receipt()).unwrap();
        let later_keys = f.keys.next_epoch().unwrap();
        let rows = restored
            .structured_history(&later_keys, &BTreeMap::new())
            .unwrap()
            .into_rows();
        assert!(rows
            .iter()
            .any(|(_, data)| matches!(data, super::super::payload::Data::Key(_))));
        assert_eq!(restored.historical_floors().unwrap(), floors);
        restored
            .capture_historical_snapshots(
                identity,
                &|_| Err(invalid()),
                &later_keys,
                &BTreeMap::new(),
            )
            .unwrap();

        assert_eq!(
            restored.encode_local().unwrap().as_slice(),
            bytes.as_slice()
        );
        assert_eq!(s.calls.load(std::sync::atomic::Ordering::SeqCst), calls);
        let latest = archive_bytes(&f.peer.env());
        for (path, bytes) in originals {
            assert_eq!(latest.get(&path), Some(&bytes));
        }
        // Any change to the snapshot, selected public state or original retained bytes fails closed.
        let mut changed = bytes.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(Package::decode_local(&changed).is_err());
        let mut changed = Package::decode_local(&bytes).unwrap();
        let path = changed
            .files
            .bytes
            .keys()
            .find(|p| p.extension().is_some_and(|e| e == "lpsource"))
            .unwrap()
            .clone();
        changed.files.bytes.get_mut(&path).unwrap()[0] ^= 1;
        assert!(changed.encode_local().is_err());
        assert!(!loaded.state.accepted);
    });
}

#[test]
fn signed_historical_floor_blocks_a_valid_older_read_before_merge_or_publication() {
    use super::super::{
        inventory_keys::Capture, migration_files::Files, migration_materials::Materials,
        migration_sources::Sources,
    };
    let f = fixture(true);
    let service = service(&f);
    api::with_test_transport(&f.origin, &service.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let old = load(&f.peer.env()).unwrap().unwrap();
        let original = old.remote(&f.peer.env()).unwrap();
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        assert_eq!(
            migration_flow::advance(&f.peer.env(), &scope)
                .unwrap()
                .phase,
            "staging"
        );
        catalog_write(
            &f,
            &mut service.rows.lock().unwrap(),
            "Newer independently captured history",
        );
        // Persist the legitimate final read, stopping before local publication creates an import.
        // The selected application state is still older than the encrypted retained history.
        let mut loaded = load(&f.peer.env()).unwrap().unwrap();
        let (read, current) = read_remote(&f.peer.env(), &scope, Some(&loaded), &Budget::new())
            .unwrap()
            .unwrap();
        let remote = original
            .verify(
                old.owner().unwrap(),
                old.session.identity.as_ref().unwrap(),
                None,
            )
            .unwrap();
        let plan = loaded.plan(&f.peer.env(), &remote).unwrap();
        assert_eq!(observed(&plan, &current).unwrap(), plan.rows.len());
        let mut next = loaded.state.clone();
        next.completed = plan.rows.len();
        next.floor = read.checkpoint().clone();
        loaded.update(&f.peer.env(), next).unwrap();
        loaded.append(&f.peer.env(), Body::Final(current)).unwrap();
        let current = loaded.final_read(&f.peer.env()).unwrap();
        let env = f.peer.env();
        let files = Files::capture(&env, None).unwrap();
        let name = env
            .state_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let observer = Capture::new(&f.peer.keychain);
        drop(
            Materials::from_files(
                &old.package.state,
                &f.keys,
                &files,
                &observer,
                &BTreeMap::new(),
            )
            .unwrap(),
        );
        drop(source_archive::captured::read_all(&files.bytes, &observer).unwrap());
        let mut package = Package::assemble(
            &old.package.state,
            &name,
            files,
            Sources::decode_local(
                &old.package.sources.encode_local().unwrap(),
                &old.package.state,
            )
            .unwrap(),
            observer.finish().unwrap(),
        )
        .unwrap();
        let identity = old.session.identity.as_ref().unwrap();
        let calls = service.calls.load(std::sync::atomic::Ordering::SeqCst);
        let before = record_runtime::snapshot(&f.peer.env()).unwrap();
        let originals = archive_bytes(&f.peer.env());
        package
            .capture_historical_snapshots(
                identity,
                &|owner| {
                    DeviceIdentity::load_selected(
                        &f.peer.keychain,
                        &owner.control.profile.profile()?,
                        owner.identity_slot.as_deref(),
                        false,
                    )
                },
                &f.keys,
                &BTreeMap::new(),
            )
            .unwrap();
        let older = original
            .verify(old.owner().unwrap(), identity, None)
            .unwrap();
        assert!(package.require_historical_read(&older, &original).is_err());
        let latest = current
            .verify(old.owner().unwrap(), identity, None)
            .unwrap();
        package.require_historical_read(&latest, &current).unwrap();
        assert_eq!(
            service.calls.load(std::sync::atomic::Ordering::SeqCst),
            calls
        );
        assert_eq!(record_runtime::snapshot(&f.peer.env()).unwrap(), before);
        assert_eq!(archive_bytes(&f.peer.env()), originals);
    });
}


/// A persisted post-cutover replacement: old A keeps a signed archive, selected B keeps only
/// its own protected role/session. The old device's local receipts cannot authorize B.
fn replacement_fixture() -> Fixture {
    replacement_fixture_kind(false)
}
fn replacement_fixture_kind(legacy: bool) -> Fixture {
    replacement_fixture_with(legacy, |_| {})
}
/// `replacement_fixture_kind`, with `edit` applied to the replaced device's library just before it is archived for the replacement.
fn replacement_fixture_with(legacy: bool, edit: impl FnOnce(&SyncEnv)) -> Fixture {
    let mut f = fixture_legacy(false, false, legacy);
    let old_env = f.first.env();
    let raw = Zeroizing::new(crate::sync::slot_rules::test_keys::encrypted());
    let (initial, generation) = record_runtime::snapshot(&old_env).unwrap();
    let invocation = crate::sync::record_import::central_local::invocation(&initial)
        .unwrap()
        .with_generation(generation);
    let imported = crate::sync::record_keys::import_local_scoped(
        &old_env,
        "unsent-replacement-key",
        raw,
        crate::vault::store::EntryOrigin::Imported,
        Some(&invocation),
    )
    .unwrap();
    let payload:crate::sync::records_v3::HostPayload=serde_json::from_value(json!({"schema":2,"alias":"old-local-edit","hostname":"retained.invalid","auth":"key","key_id":imported.key_id})).unwrap();
    crate::sync::record_commands::edit_records(&old_env, |state, now| {
        crate::sync::record_repository::create_host(
            state,
            &"9".repeat(16),
            crate::sync::records_v3::HostScope::Local,
            payload.clone(),
            now,
        )
        .map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    edit(&old_env);
    let original = record_runtime::snapshot(&old_env).unwrap().0;
    let old = original.local.central.as_ref().unwrap();
    assert!(!old.replica.as_ref().unwrap().pending.is_empty());
    let operation = "8".repeat(32);
    let receipt = {
        let life = old_env.runtime.lifecycle.lock().unwrap();
        super::super::replacement_archive::prepare(&old_env, &life, &original, 0, &operation)
            .unwrap()
            .receipt()
            .clone()
    };
    assert!(receipt.history_hash.is_some());
    let new_session = controller::context(&f.peer.env()).unwrap();
    let profile = old.control.profile.profile().unwrap();
    let encoded = f
        .peer
        .keychain
        .get(&profile.slot("device"))
        .unwrap()
        .unwrap();
    f.first
        .keychain
        .set(
            &profile.device_slot("device", Some(&operation)).unwrap(),
            &encoded,
        )
        .unwrap();
    let identity = Arc::new(
        DeviceIdentity::load_selected(&f.first.keychain, &profile, Some(&operation), false)
            .unwrap(),
    );
    let mut next = original.clone();
    let mut owner = record_runtime::snapshot(&f.peer.env())
        .unwrap()
        .0
        .local
        .central
        .unwrap();
    owner.identity_slot = Some(operation.clone());
    owner.control.cutover = true;
    owner.control.phase = super::super::client_state::Phase::Active;
    owner.control.library = old.control.library.clone();
    let mut replica = old.replica.as_ref().unwrap().clone();
    replica.pending.clear();
    replica.conflicts.clear();
    owner.replica = Some(replica);
    owner
        .replacement_archives
        .push(super::super::replacement_publication::Archive {
            receipt,
            previous_selection: old.identity_slot.clone(),
            highwater: old.control.highwater.clone(),
            minimums: vec![old.replica.as_ref().unwrap().checkpoint.clone()],
            creation_head: Some(old.replica.as_ref().unwrap().creation_head.clone()),
            creation_authorization_epoch: Some(
                old.replica.as_ref().unwrap().creation_authorization_epoch,
            ),
            target: identity.device(),
            approved_head: owner.control.highwater.as_ref().unwrap().head.clone(),
            route: super::super::replacement::Route::TrustedDevice,
            needs_reconciliation: true,
        });
    owner.validate().unwrap();
    next.local.central = Some(owner.clone());
    next.local.credential_approvals.clear();
    assert!(next
        .local
        .central_projection
        .as_ref()
        .unwrap()
        .validate(&owner)
        .is_err());
    next.local.central_projection = None;
    next.local.central_cache_source = Some(Box::new(
        owner.replacement_archives.last().unwrap().receipt.clone(),
    ));
    crate::sync::records_v3::validate_state(&next).unwrap();
    // Only test setup models the already durable replacement. Runtime code must use its
    // sealed replacement publication; no ordinary mutation exception is added for this fixture.
    fs::write(&old_env.state_path, serde_json::to_vec(&next).unwrap()).unwrap();
    let probe = record_runtime::probe_startup(&old_env.state_path, "replacement");
    record_runtime::activate_probe(&mut f.first.runtime.core.lock().unwrap(), probe).unwrap();
    f.first.runtime.core.lock().unwrap().central_session = Some(Arc::new(Session {
        profile: new_session.profile.clone(),
        identity: Some(identity),
        tokens: Arc::new(LoginTokens {
            issuer: new_session.tokens.issuer.clone(),
            subject: new_session.tokens.subject.clone(),
            nonce: new_session.tokens.nonce.clone(),
            access: new_session.tokens.access.clone(),
            refresh: new_session.tokens.refresh.clone(),
            expires_in: std::time::Duration::from_secs(3600),
        }),
        device: Some(DeviceSession::synthetic_for_test(
            owner.control.account_id.clone(),
            DeviceState::Active,
            owner.control.auth_epoch,
            std::time::Duration::from_secs(3600),
        )),
        device_access_denied: false,
        tokens_started: std::time::Instant::now(),
    }));
    std::mem::swap(&mut f.first, &mut f.peer);
    f
}
#[test]
fn replacement_history_reconciles_unsent_private_material_and_old_local_receipts_after_restart()
{
    let f = replacement_fixture();
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let before = record_runtime::snapshot(&env).unwrap().0;
        let owner = before.local.central.as_ref().unwrap();
        assert!(!owner.can_upload());
        assert!(super::super::projection::Plan::current(owner.clone(), &f.keys).is_err());
        assert!(super::super::projection::Plan::inventory(owner.clone(), &f.keys).is_err());
        assert!(super::super::projection::Plan::reconciliation_inventory(
            owner.clone(),
            &f.keys
        )
        .unwrap()
        .complete());
        let generation = record_runtime::snapshot(&env).unwrap().1;
        let mut forged = before.clone();
        forged.local.central_cache_source = None;
        for archive in &mut forged.local.central.as_mut().unwrap().replacement_archives {
            archive.needs_reconciliation = false;
        }
        assert!(record_runtime::commit_candidate(&env, generation, forged.clone()).is_err());
        assert!(record_runtime::save_active(&env.state_path, &forged).is_err());
        assert_eq!(record_runtime::snapshot(&env).unwrap().0, before);
        let archive_path = fs::read_dir(
            env.state_path
                .parent()
                .unwrap()
                .join("central-recovery-archives"),
        )
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "lparch"))
        .unwrap();
        let bytes = fs::read(&archive_path).unwrap();
        let mut changed = bytes.clone();
        let n = changed.len() - 1;
        changed[n] ^= 1;
        fs::write(&archive_path, &changed).unwrap();
        let expected_scope = Scope::from_state(&before).unwrap();
        assert!(migration_flow::prepare(&env, &expected_scope).is_err());
        assert_eq!(fs::read(&archive_path).unwrap(), changed);
        assert_eq!(record_runtime::snapshot(&env).unwrap().0, before);
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
        fs::write(&archive_path, &bytes).unwrap();
        let originals: BTreeMap<_, _> = fs::read_dir(
            env.state_path
                .parent()
                .unwrap()
                .join("central-recovery-archives"),
        )
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            (p.file_name().unwrap().to_owned(), fs::read(p).unwrap())
        })
        .collect();
        let (scope, ticket) = prepared(&f);
        assert_eq!(
            load(&env).unwrap().unwrap().state.policy,
            "replacement-history-v1"
        );
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
        let old_role = owner.control.profile.profile().unwrap().slot("device");
        f.peer.keychain.delete(&old_role).unwrap();
        reopen(&f.peer);
        assert!(migration_flow::confirm(&env, &scope, &"0".repeat(64)).is_err());
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        let calls = s.calls.load(std::sync::atomic::Ordering::SeqCst);
        let limited = Budget::limited(0, std::time::Duration::from_secs(30));
        let paused = run(&env, &scope, Action::Continue, &limited).unwrap();
        assert!(matches!(
            paused.progress.phase,
            "staging" | "reading" | "publishing"
        ));
        assert!(paused.progress.approved);
        assert_eq!(limited.used(), 0);
        assert_eq!(s.calls.load(std::sync::atomic::Ordering::SeqCst), calls);
        assert_eq!(record_runtime::snapshot(&env).unwrap().0, before);
        finish(&f, &scope);
        let after = record_runtime::snapshot(&env).unwrap().0;
        let current = after.local.central.as_ref().unwrap();
        assert!(current.can_upload());
        assert!(current
            .replacement_archives
            .iter()
            .all(|a| !a.needs_reconciliation));
        super::super::replacement_reconciliation::verify_completed(&before, &after).unwrap();
        assert!(owner.verify_transition(current).is_err());
        after
            .local
            .central_projection
            .as_ref()
            .unwrap()
            .validate(current)
            .unwrap();
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
        let vault = crate::vault::store::read_vault(
            &crate::vault::store::vault_path(&env.state_path),
            &f.peer.keychain,
        )
        .unwrap();
        let key = after
            .local
            .keys
            .values()
            .find(|k| k.public.name == "unsent-replacement-key")
            .unwrap();
        assert_eq!(
            vault.get(&key.vault_id).unwrap().unwrap().private_key,
            crate::sync::slot_rules::test_keys::encrypted()
        );
        let serialized = serde_json::to_string(&after).unwrap();
        assert!(serialized.contains("old-local-edit"));
        let kept: BTreeMap<_, _> = fs::read_dir(
            env.state_path
                .parent()
                .unwrap()
                .join("central-recovery-archives"),
        )
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            (p.file_name().unwrap().to_owned(), fs::read(p).unwrap())
        })
        .collect();
        assert_eq!(kept, originals);
        let completed = record_runtime::snapshot(&env).unwrap();
        assert_eq!(
            migration_flow::advance(&env, &scope).unwrap().phase,
            "complete"
        );
        assert_eq!(record_runtime::snapshot(&env).unwrap(), completed);
    });
}

#[test]
fn replacement_history_keeps_its_block_until_vault_and_cache_publication_resume_together() {
    use crate::sync::record_import::{with_test_step, PublishStep};
    let f = replacement_fixture();
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let original = record_runtime::snapshot(&env).unwrap().0;
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        let old = original
            .local
            .central
            .as_ref()
            .unwrap()
            .control
            .profile
            .profile()
            .unwrap()
            .slot("device");
        f.peer.keychain.delete(&old).unwrap();
        let mut stopped = false;
        for _ in 0..30 {
            match with_test_step(
                |step| {
                    if step == PublishStep::VaultSaved {
                        Err(invalid())
                    } else {
                        Ok(())
                    }
                },
                || migration_flow::advance(&env, &scope),
            ) {
                Ok(progress) => assert_ne!(progress.phase, "complete"),
                Err(_) => {
                    stopped = true;
                    break;
                }
            }
        }
        assert!(stopped);
        let blocked = record_runtime::snapshot(&env).unwrap().0;
        assert!(super::super::replacement_reconciliation::required(
            blocked.local.central.as_ref().unwrap()
        ));
        assert!(blocked.local.central_cache_source.is_some());
        assert_eq!(blocked, original);
        reopen(&f.peer);
        finish(&f, &scope);
        let completed = record_runtime::snapshot(&env).unwrap().0;
        assert!(completed.local.central_cache_source.is_none());
        assert!(completed.local.central.as_ref().unwrap().can_upload());
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
    });
}

#[test]
fn replacement_history_requires_retirement_for_original_legacy_books_and_keeps_their_data() {
    let f = replacement_fixture_kind(true);
    let mut s = service(&f);
    assert!(super::super::source_capture::reconciliation_has_legacy(&f.peer.env()).unwrap());
    let mut not_retired = retired_status(&f);
    not_retired["phase"] = json!("committed");
    let missing = migration_status_mock(&mut s, &f, not_retired);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let scope =
            Scope::from_state(&record_runtime::snapshot(&f.peer.env()).unwrap().0).unwrap();
        assert!(migration_flow::prepare(&f.peer.env(), &scope).is_err());
        assert!(super::super::replacement_reconciliation::required(
            record_runtime::snapshot(&f.peer.env())
                .unwrap()
                .0
                .local
                .central
                .as_ref()
                .unwrap()
        ));
        assert_eq!(s.rows.lock().unwrap().len(), f.rows.len());
    });
    missing.remove();
    let _retired = migration_status_mock(&mut s, &f, retired_status(&f));
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let loaded = load(&f.peer.env()).unwrap().unwrap();
        let retained = loaded
            .package
            .structured_history(&f.keys, &BTreeMap::new())
            .unwrap();
        assert!(retained.rows().iter().any(|(_,data)|matches!(data,super::super::payload::Data::Key(private) if private.private()==crate::sync::slot_rules::test_keys::plain())));
        drop(retained);
        drop(loaded);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        assert!(record_runtime::snapshot(&f.peer.env())
            .unwrap()
            .0
            .local
            .central
            .as_ref()
            .unwrap()
            .can_upload());
        assert!(s.rows.lock().unwrap().starts_with(&f.rows));
    });
}

#[test]
fn second_device_merge_preserves_tunnel_rules_and_remaps_their_source_host() {
    use crate::sync::tunnel_rules::{self, TunnelRule};
    let f = fixture(true);
    let rule: TunnelRule = serde_json::from_value(json!({"id":"d".repeat(16),"name":"Imported database","host_id":"a".repeat(16),"forward":{"kind":"local","bind_address":"127.0.0.1","port":15432,"target_host":"imported-db.internal","target_port":5432}})).unwrap();
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        tunnel_rules::set(s, None, &rule.id, None, Some(rule.clone()), now)
            .map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    // A route this device saved for the same source host: it follows the host, as the tunnel does.
    let transport = crate::sync::transports::tests::iap(&"a".repeat(16));
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        crate::sync::transports::set(s, &transport.host_id, None, Some(transport.clone()), now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    assert_eq!(crate::sync::transports::view(&record_runtime::snapshot(&f.peer.env()).unwrap().0).len(), 1);
    let service = service(&f);
    api::with_test_transport(&f.origin, &service.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        let rules = tunnel_rules::view(&state);
        assert_eq!(rules.len(), 1);
        assert_ne!(rules[0].rule.id, rule.id);
        assert_ne!(rules[0].rule.host_id, rule.host_id);
        assert_eq!(rules[0].rule.forward, rule.forward);
        assert!(state
            .spaces
            .values()
            .flat_map(|s| s.records.values())
            .any(|r| r.record.id == rules[0].rule.host_id
                && !r.record.deleted
                && r.record.payload["alias"] == "peer-local-host"));
        assert!(state.local.tunnel_rules.is_empty());
        let host_id = &rules[0].rule.host_id;
        assert_eq!(
            crate::sync::transports::view(&state),
            vec![crate::sync::transports::HostTransport { host_id: host_id.clone(), ..transport.clone() }],
            "the route is kept, under the id the tunnel's host was given"
        );
        assert!(!crate::sync::transports::synced(&state, host_id));
        assert!(crate::sync::records_v3::validate_state(&state).is_ok());
    });
}

/// Adopting a library whose Catalog holds a route keeps the route, as the library's. The initial projection writes it into the
/// account, from which its ledger rebuilds the Catalog; the ledger used to refuse such a library ("Initial projection ledger is
/// invalid.").
#[test]
fn adopting_a_library_whose_catalog_holds_a_route_keeps_the_route() {
    use crate::sync::transports;
    let f = fixture(true);
    let s = service(&f);
    // The library holds no host for it: the Catalog tolerates such a route, as it tolerates such a tunnel.
    let route: transports::HostTransport = serde_json::from_value(json!({"host_id":"c".repeat(16),"kind":{"type":"gcp_iap","project":"acme-dev-654321","zone":"asia-east1-b","instance":"jumpbox"}})).unwrap();
    catalog_edit(&f, &mut s.rows.lock().unwrap(), |catalog| catalog.transports.push(route.clone()));
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert_eq!(transports::get(&state, &route.host_id), Some(route.clone()));
        assert!(transports::synced(&state, &route.host_id));
        assert_eq!(state.version, transports::SYNC_STATE_VERSION);
        crate::sync::records_v3::validate_state(&state).unwrap();
        assert!(s.rows.lock().unwrap().len() > f.rows.len() + 1, "the device's own library was merged in too");
    });
}

/// Adopting a library whose Catalog holds a saved database keeps the database, as the library's: the initial projection writes its
/// row into the account, from which its ledger rebuilds the Catalog, and the state takes the version the row needs.
#[test]
fn adopting_a_library_whose_catalog_holds_a_database_keeps_the_database() {
    use crate::sync::databases::{self, tests::database};
    let f = fixture(true);
    let s = service(&f);
    let saved = database("00000000000000d1");
    catalog_edit(&f, &mut s.rows.lock().unwrap(), |catalog| catalog.databases.push(saved.clone()));
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert_eq!(databases::view(&state).into_iter().map(|row| (row.database, row.synced)).collect::<Vec<_>>(), [(saved.clone(), true)]);
        assert_eq!(state.version, databases::STATE_VERSION);
        crate::sync::records_v3::validate_state(&state).unwrap();
        assert!(s.rows.lock().unwrap().len() > f.rows.len() + 1, "the device's own library was merged in too");
    });
}

/// Adoption keeps the routes this device saved, and what its grant requests taught it,
/// under the ids the merge gives their hosts. They stay this device's until the publish step moves them into the library.
#[test]
fn adoption_rekeys_local_routes_to_the_adopted_host_ids() {
    use crate::sync::{
        records_v3::HostScope,
        transports::{self, tests::with_pam, GrantMemory, HostTransport},
    };
    let f = fixture(true);
    let host = "a".repeat(16);
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        let saved = transports::set(s, &host, None, Some(with_pam(&host)), now)
            .map_err(|e| AppError::Other(e.to_string()))?;
        transports::remember_grant_request(&saved, &host, "restart app-api", 1800, now)
            .map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    let memory = GrantMemory {
        justification: "restart app-api".into(),
        duration_secs: 1800,
    };
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let operation = load(&f.peer.env()).unwrap().unwrap().state.operation;
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let adopted = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        // The id the merge wrote for the host, read back from the adopted library.
        let new_id = merged_host_id(&adopted, "peer-local-host");
        assert_eq!(
            new_id,
            merge::adopted_host_id(&operation, &HostScope::Local, &host).unwrap()
        );
        assert_eq!(
            transports::get(&adopted, &new_id).map(|t| t.kind),
            Some(with_pam(&host).kind)
        );
        assert_eq!(transports::get(&adopted, &host), None);
        assert!(
            !transports::synced(&adopted, &new_id),
            "this device's until the publish step moves it in"
        );
        assert_eq!(transports::grant_memory(&adopted, &new_id), Some(memory.clone()));
        assert_eq!(transports::grant_memory(&adopted, &host), None);
        assert!(
            crate::sync::record_repository::get_host(&adopted, &new_id).is_ok(),
            "the library has the host the route names"
        );
        assert_eq!(adopted.version, transports::SYNC_STATE_VERSION);
        crate::sync::records_v3::validate_state(&adopted).unwrap();
        // The next round's publish step makes the route the library's and its capture publishes it; the device that published the
        // library receives it.
        let route = HostTransport {
            host_id: new_id.clone(),
            ..with_pam(&host)
        };
        super::super::round::sync_once(&f.peer.env()).unwrap();
        let published = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert_eq!(transports::get(&published, &new_id), Some(route.clone()));
        assert!(transports::synced(&published, &new_id));
        assert!(published.local.transports.is_empty());
        assert_eq!(transports::grant_memory(&published, &new_id), Some(memory));
        super::super::round::sync_once(&f.first.env()).unwrap();
        let first = record_runtime::snapshot(&f.first.env()).unwrap().0;
        assert_eq!(transports::get(&first, &new_id), Some(route));
        assert_eq!(transports::grant_memory(&first, &new_id), None, "grant memory never syncs");
    });
}

/// An adoption carries a database reached through a host to the id the merge gives that host, though no route and no grant memory
/// name the host. The database stays this device's own, under the host's new id, until the publish step moves it into the library,
/// and the device that published the library receives it with that route.
#[test]
fn an_adoption_carries_a_database_route_host_without_a_route_of_its_own() {
    use crate::sync::{
        databases::{self, tests::database, DatabaseNetwork, SavedDatabase},
        records_v3::HostScope,
        transports,
    };
    let f = fixture(true);
    let host = "a".repeat(16);
    let saved = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(host.clone()), ..database("00000000000000d1") };
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        databases::set(s, &saved.id, None, Some(saved.clone()), now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    let before = record_runtime::snapshot(&f.peer.env()).unwrap().0;
    assert!(
        transports::view(&before).is_empty() && before.local.transport_grants.is_empty(),
        "no route and no grant memory name the host"
    );
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        let operation = load(&f.peer.env()).unwrap().unwrap().state.operation;
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let adopted = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        // The id the merge wrote for the host, read back from the adopted library.
        let new_id = merged_host_id(&adopted, "peer-local-host");
        assert_eq!(new_id, merge::adopted_host_id(&operation, &HostScope::Local, &host).unwrap());
        let carried = SavedDatabase { via_host: Some(new_id.clone()), ..saved.clone() };
        let kept: Vec<_> = adopted.local.databases.values().filter_map(|row| databases::decode(&row.record)).collect();
        assert_eq!(kept, [carried.clone()], "this device's own until the publish step moves it in, under the host's new id");
        assert!(
            crate::sync::record_repository::get_host(&adopted, &new_id).is_ok(),
            "the library has the host the route names"
        );
        assert_eq!(adopted.version, databases::ROUTE_STATE_VERSION);
        crate::sync::records_v3::validate_state(&adopted).unwrap();
        // The next round's publish step makes it the library's and its capture publishes it; the device that published the library
        // receives it.
        super::super::round::sync_once(&f.peer.env()).unwrap();
        let published = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert_eq!(
            databases::view(&published).into_iter().map(|row| (row.database, row.synced)).collect::<Vec<_>>(),
            [(carried.clone(), true)]
        );
        assert!(published.local.databases.is_empty());
        super::super::round::sync_once(&f.first.env()).unwrap();
        let first = record_runtime::snapshot(&f.first.env()).unwrap().0;
        assert_eq!(databases::view(&first).into_iter().map(|row| row.database).collect::<Vec<_>>(), [carried]);
    });
}

/// This device brings no routes, so the library's routes are no part of what its merge owns. A rebase on another device's
/// Catalog edit carries them as they are instead of pausing the merge ("Imported collection names or ordering changed on another
/// device"), and the adoption keeps them.
#[test]
fn a_rebased_adoption_into_a_library_whose_catalog_holds_a_route_keeps_the_route() {
    use crate::sync::transports;
    let f = fixture(true);
    let s = service(&f);
    let route = transports::tests::iap(&"c".repeat(16));
    catalog_edit(&f, &mut s.rows.lock().unwrap(), |catalog| {
        catalog.transports.push(route.clone())
    });
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let (scope, ticket) = prepared(&f);
        // Another device edits the Catalog after this merge was planned: the merge's Catalog is rebased on that edit.
        catalog_write(&f, &mut s.rows.lock().unwrap(), "A concurrent collection");
        migration_flow::confirm(&f.peer.env(), &scope, &ticket).unwrap();
        finish(&f, &scope);
        let state = record_runtime::snapshot(&f.peer.env()).unwrap().0;
        assert!(state.spaces.contains_key(&"f".repeat(64)), "the other device's edit is kept");
        assert_eq!(transports::get(&state, &route.host_id), Some(route.clone()));
        assert!(transports::synced(&state, &route.host_id));
        crate::sync::records_v3::validate_state(&state).unwrap();
    });
}

/// A merge whose Catalog would not fit in one sync record is refused with the room sentence,
/// before anything is sent.
#[test]
fn an_adoption_merge_that_would_not_fit_is_refused() {
    use crate::sync::{
        central::payload::catalog_fits,
        transports,
        tunnel_rules::{self, TunnelRule},
    };
    let tunnel = |n: usize, host: &str| -> TunnelRule {
        serde_json::from_value(json!({"id":format!("{:016x}", 0x1000 + n),"name":"t".repeat(128),"host_id":host,
            "forward":{"kind":"local","bind_address":"127.0.0.1","port":15432,"target_host":"db.internal","target_port":5432}}))
        .unwrap()
    };
    let f = fixture(true);
    // This device brings two long tunnels for its host.
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        let mut next = s.clone();
        for n in 0..2 {
            let rule = tunnel(n, &"a".repeat(16));
            next = tunnel_rules::set(&next, None, &rule.id.clone(), None, Some(rule), now)
                .map_err(|e| AppError::Other(e.to_string()))?;
        }
        Ok(next)
    })
    .unwrap();
    let s = service(&f);
    // The library's Catalog holds as many long tunnels as fit.
    catalog_edit(&f, &mut s.rows.lock().unwrap(), |catalog| {
        for n in 100.. {
            catalog.tunnels.push(tunnel(n, &"c".repeat(16)));
            if !catalog_fits(catalog) {
                catalog.tunnels.pop();
                break;
            }
        }
    });
    let published = s.rows.lock().unwrap().len();
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        let error = migration_flow::prepare(&env, &scope)
            .err()
            .expect("the merge is refused");
        assert_eq!(error.to_string(), transports::NO_ROOM);
        assert_eq!(s.rows.lock().unwrap().len(), published, "nothing was sent");
    });
}

/// `followed_host_ids` reads hosts from the rows the merge rewrites, not from the source's own tables, which are empty here as a
/// replacement's history view leaves them. A host that a route (this device's own or the library's) or grant memory names is followed
/// when exactly one of its identities ends live in those rows, under the id the merge gives that identity. A host live in two scopes,
/// one whose last row is a tombstone and a missing one are not followed: what names them goes.
#[test]
fn followed_host_ids_come_from_the_rows_the_merge_rewrites() {
    use super::super::payload::{Data, Identity};
    use crate::sync::{
        record::{record_key, LocalRecord, Record, RecordKind},
        records_v3::HostScope,
        state_v2::AccountState,
        transports::{self, tests::{iap, saved_on_this_device}, GrantMemory},
    };
    let [local, shared, both, deleted, closed, missing, remembered] =
        ["1", "2", "3", "4", "5", "6", "7"].map(|n| n.repeat(16));
    let space = HostScope::Space {
        space_id: "e".repeat(64),
    };
    let live = || {
        Data::Host(
            serde_json::from_value(json!({"schema":2,"alias":"host","hostname":"fixture.invalid","auth":"password"})).unwrap(),
        )
    };
    let row = |id: &str, scope: &HostScope, data: Data| {
        let identity = Identity {
            kind: "host".into(),
            id: id.into(),
            scope: Some(scope.clone()),
        };
        (identity, data)
    };
    let original = [
        row(&local, &HostScope::Local, live()),
        row(&shared, &space, live()),
        row(&both, &HostScope::Local, live()),
        row(&both, &space, live()),
        row(&deleted, &HostScope::Local, live()),
        row(&deleted, &HostScope::Local, Data::Deleted),
        // Live in this device's own scope; its collection identity is closed by a later tombstone, as a retained one is.
        row(&closed, &space, live()),
        row(&closed, &HostScope::Local, live()),
        row(&closed, &space, Data::Deleted),
        row(&remembered, &HostScope::Local, live()),
    ];
    let mut state: SyncStateV3 = serde_json::from_value(json!({"version":10,"device_id":"d".repeat(32),"device_name":"fixture",
        "relay_url":"http://127.0.0.1","last_sync_ms":null,"last_error":null}))
    .unwrap();
    // `shared`'s route is the library's; the others are this device's own, and `remembered` has grant memory but no route.
    let mut account = AccountState::new(&"a".repeat(64));
    let wire = transports::wire_id(&shared);
    account.records.insert(
        record_key(RecordKind::Meta, &wire),
        LocalRecord {
            record: Record {
                kind: RecordKind::Meta,
                id: wire.clone(),
                version: 1,
                updated_at_ms: 1,
                device_id: "d".repeat(32),
                deleted: false,
                payload: json!({"schema":1,"transport":iap(&shared)}),
            },
            seq: 0,
            dirty: false,
        },
    );
    state.account = Some(account);
    for id in [&local, &both, &deleted, &closed, &missing] {
        state = saved_on_this_device(&state, &iap(id));
    }
    state.local.transport_grants.insert(
        remembered.clone(),
        GrantMemory {
            justification: "restart app-api".into(),
            duration_secs: 1800,
        },
    );
    let operation = "7".repeat(32);
    let adopted = |id: &str, scope: &HostScope| (id.to_owned(), merge::adopted_host_id(&operation, scope, id).unwrap());
    assert_eq!(
        merge::followed_host_ids(&state, &original, &operation).unwrap(),
        BTreeMap::from([
            adopted(&local, &HostScope::Local),
            adopted(&shared, &space),
            adopted(&closed, &HostScope::Local),
            adopted(&remembered, &HostScope::Local),
        ])
    );
}

/// The hosts that the saved databases a leave keeps are reached through are followed too, though no route and no grant memory name
/// them: this device's own databases and the library's rows alike. A database on its public IP names no host, and the host of a
/// database the library removed is not followed for a copy this device kept of it.
#[test]
fn followed_host_ids_include_the_hosts_kept_databases_are_reached_through() {
    use super::super::payload::{Data, Identity};
    use crate::sync::{
        databases::{self, tests::{database, saved_on_this_device}, DatabaseNetwork, SavedDatabase},
        records_v3::HostScope,
        transports::tests::in_central_mode,
    };
    let [own, shared, removed] = ["1", "2", "3"].map(|n| n.repeat(16));
    let through = |id: &str, host: &str| SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(host.into()), ..database(id) };
    let live = |id: &str| {
        let identity = Identity { kind: "host".into(), id: id.into(), scope: Some(HostScope::Local) };
        let host = serde_json::from_value(json!({"schema":2,"alias":"host","hostname":"fixture.invalid","auth":"password"})).unwrap();
        (identity, Data::Host(host))
    };
    let original = [live(&own), live(&shared), live(&removed)];
    // The library holds a database through `shared` and removed one through `removed`; this device keeps a database through `own`,
    // a copy of the removed one, and one on its public IP.
    let gone = through("00000000000000d3", &removed);
    let mut state = in_central_mode(databases::tests::state());
    state = databases::set(&state, "00000000000000d2", None, Some(through("00000000000000d2", &shared)), 1).unwrap();
    state = databases::set(&state, &gone.id, None, Some(gone.clone()), 1).unwrap();
    state = databases::set(&state, &gone.id, Some(&gone), None, 2).unwrap();
    for kept in [through("00000000000000d1", &own), gone, database("00000000000000d4")] {
        state = saved_on_this_device(&state, &kept);
    }
    let operation = "7".repeat(32);
    let adopted = |id: &str| (id.to_owned(), merge::adopted_host_id(&operation, &HostScope::Local, id).unwrap());
    assert_eq!(
        merge::followed_host_ids(&state, &original, &operation).unwrap(),
        BTreeMap::from([adopted(&own), adopted(&shared)])
    );
}

/// A replacement keeps the replaced library's routes. The route of a host that survives becomes this device's own, under the
/// host's new id, for the publish step to move into the new library; a route whose host does not survive is gone. The merge itself
/// brings no routes.
#[test]
fn a_replacement_keeps_the_replaced_librarys_route_of_a_surviving_host_as_this_devices_own() {
    use crate::sync::{
        records_v3::HostScope,
        transports::{self, tests::iap, HostTransport},
    };
    // The replaced device's own host, which the replacement carries over, and an id that names no host.
    let (kept, gone) = ("9".repeat(16), "c".repeat(16));
    let f = replacement_fixture_with(false, |env| {
        crate::sync::record_commands::edit_records(env, |s, now| {
            let next = transports::set(s, &kept, None, Some(iap(&kept)), now)
                .map_err(|e| AppError::Other(e.to_string()))?;
            transports::set(&next, &gone, None, Some(iap(&gone)), now)
                .map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
    });
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let before = record_runtime::snapshot(&env).unwrap().0;
        assert!(
            transports::synced(&before, &kept) && transports::synced(&before, &gone),
            "both are the replaced library's routes"
        );
        let (scope, ticket) = prepared(&f);
        let operation = load(&env).unwrap().unwrap().state.operation;
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        finish(&f, &scope);
        let after = record_runtime::snapshot(&env).unwrap().0;
        // The id the merge wrote for the host, read back from the reconciled library.
        let moved = merged_host_id(&after, "old-local-edit");
        assert_eq!(
            moved,
            merge::adopted_host_id(&operation, &HostScope::Local, &kept).unwrap()
        );
        let route = HostTransport {
            host_id: moved.clone(),
            ..iap(&kept)
        };
        assert_eq!(transports::get(&after, &moved), Some(route.clone()));
        assert!(
            !transports::synced(&after, &moved),
            "this device's own until a capture publishes it"
        );
        assert!(
            crate::sync::record_repository::get_host(&after, &moved).is_ok(),
            "its host survived the replacement"
        );
        assert_eq!(transports::get(&after, &gone), None, "its host did not survive");
        assert_eq!(transports::view(&after), vec![route]);
        assert_eq!(after.version, transports::SYNC_STATE_VERSION);
        crate::sync::records_v3::validate_state(&after).unwrap();
    });
}

/// A replacement carries the replaced library's database reached through a host that survives to the id the merge gives that host,
/// though no route and no grant memory name it: the database becomes this device's own, under the host's new id.
#[test]
fn a_replacement_carries_the_replaced_librarys_database_to_its_route_hosts_new_id() {
    use crate::sync::{
        databases::{self, tests::database, DatabaseNetwork, SavedDatabase},
        records_v3::HostScope,
        transports,
    };
    // The replaced device's own host, which the replacement carries over.
    let host = "9".repeat(16);
    let saved = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(host.clone()), ..database("00000000000000d1") };
    let f = replacement_fixture_with(false, |env| {
        crate::sync::record_commands::edit_records(env, |s, now| {
            databases::set(s, &saved.id, None, Some(saved.clone()), now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
    });
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let before = record_runtime::snapshot(&env).unwrap().0;
        assert_eq!(
            databases::view(&before).into_iter().map(|row| (row.database, row.synced)).collect::<Vec<_>>(),
            [(saved.clone(), true)],
            "the replaced library's"
        );
        assert!(
            transports::view(&before).is_empty() && before.local.transport_grants.is_empty(),
            "no route and no grant memory name the host"
        );
        let (scope, ticket) = prepared(&f);
        let operation = load(&env).unwrap().unwrap().state.operation;
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        finish(&f, &scope);
        let after = record_runtime::snapshot(&env).unwrap().0;
        // The id the merge wrote for the host, read back from the reconciled library.
        let moved = merged_host_id(&after, "old-local-edit");
        assert_eq!(moved, merge::adopted_host_id(&operation, &HostScope::Local, &host).unwrap());
        let kept: Vec<_> = after.local.databases.values().filter_map(|row| databases::decode(&row.record)).collect();
        assert_eq!(kept, [SavedDatabase { via_host: Some(moved), ..saved.clone() }], "this device's own, under the host's new id");
        assert_eq!(after.version, databases::ROUTE_STATE_VERSION);
        crate::sync::records_v3::validate_state(&after).unwrap();
    });
}

/// A database's password is not carried into the merged library: the merge succeeds and sends no password record for it.
#[test]
fn a_replacement_does_not_carry_a_databases_password_into_the_merged_library() {
    use crate::sync::{
        central::passwords::{self, DatabaseBinding},
        databases::{self, tests::postgres},
    };
    const DB: &str = "00000000000000d1";
    let f = replacement_fixture_with(false, |env| {
        crate::sync::record_commands::edit_records(env, |s, now| {
            databases::set(s, DB, None, Some(postgres(DB)), now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        let binding = DatabaseBinding::of(&postgres(DB)).unwrap();
        passwords::change_database(env, DB, Some((&binding, "synthetic database password"))).unwrap();
    });
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        finish(&f, &scope);
        let rows = s.rows.lock().unwrap();
        assert!(rows.len() > f.rows.len(), "the merge sent this device's records");
        assert!(
            rows[f.rows.len()..].iter().all(|row| row.envelope.header.kind != "password"),
            "no password record was sent"
        );
        crate::sync::records_v3::validate_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
    });
}

/// The id of the live host called `alias` in one of `state`'s collections: where an adoption or a replacement merges this device's
/// hosts, under the ids the merge writes for them.
fn merged_host_id(state: &SyncStateV3, alias: &str) -> String {
    let mut found = state
        .spaces
        .values()
        .flat_map(|space| space.records.values())
        .filter(|row| {
            row.record.kind == crate::sync::record::RecordKind::Host
                && !row.record.deleted
                && row.record.payload["alias"] == alias
        });
    let row = found.next().expect("the merged host");
    assert!(found.next().is_none(), "one merged host called {alias}");
    row.record.id.clone()
}

/// A route follows its host to exactly the id the merge writes for it, whatever the host's scope. Here the host is in a
/// collection of the replaced library, and its merged id is read back from the reconciled library.
#[test]
fn a_replacement_moves_a_collection_hosts_route_to_the_id_the_merge_wrote() {
    use crate::sync::{
        record::{record_key, LocalRecord, Record, RecordKind},
        records_v3::{HostScope, SpaceStateV3},
        transports::{self, tests::iap, HostTransport},
    };
    let (collection, host) = ("d".repeat(64), "8".repeat(16));
    let f = replacement_fixture_with(false, |env| {
        record_runtime::mutate_records(env, |s| {
            // A collection of the replaced library, a host in it, and the library's route for that host.
            let mut next = s.clone();
            let payload = json!({"schema":1,"name":"Shared","slug":format!("central-{}", &collection[..16]),"created_at_ms":1,"previous_id":null});
            next.account.as_mut().unwrap().records.insert(
                record_key(RecordKind::Space, &collection),
                LocalRecord {
                    record: Record {
                        kind: RecordKind::Space,
                        id: collection.clone(),
                        version: 1,
                        updated_at_ms: 1,
                        device_id: next.device_id.clone(),
                        deleted: false,
                        payload,
                    },
                    seq: 0,
                    dirty: false,
                },
            );
            next.spaces.insert(
                collection.clone(),
                SpaceStateV3 {
                    selected: true,
                    baseline_established: true,
                    ..Default::default()
                },
            );
            let payload: crate::sync::records_v3::HostPayload = serde_json::from_value(
                json!({"schema":2,"alias":"collection-jump","hostname":"collection.invalid","auth":"password"}),
            )
            .unwrap();
            let scope = HostScope::Space {
                space_id: collection.clone(),
            };
            let next = crate::sync::record_repository::create_host(&next, &host, scope, payload, 2)
                .map_err(|e| AppError::Other(e.to_string()))?;
            transports::set(&next, &host, None, Some(iap(&host)), 3)
                .map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
    });
    let s = service(&f);
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        assert!(transports::synced(&record_runtime::snapshot(&env).unwrap().0, &host));
        let (scope, ticket) = prepared(&f);
        migration_flow::confirm(&env, &scope, &ticket).unwrap();
        finish(&f, &scope);
        let after = record_runtime::snapshot(&env).unwrap().0;
        let merged = merged_host_id(&after, "collection-jump");
        assert_ne!(merged, host);
        assert_eq!(
            transports::get(&after, &merged),
            Some(HostTransport {
                host_id: merged.clone(),
                ..iap(&host)
            })
        );
        assert!(!transports::synced(&after, &merged), "this device's own until the publish step moves it in");
        assert_eq!(transports::get(&after, &host), None);
        crate::sync::records_v3::validate_state(&after).unwrap();
    });
}

/// The room check runs on a merged Catalog that is otherwise valid. A Catalog refused for another reason, here one tunnel past the
/// 256 a library holds, keeps its own refusal rather than the room sentence.
#[test]
fn an_adoption_merge_past_the_tunnel_count_is_not_refused_as_out_of_room() {
    use crate::sync::{
        transports,
        tunnel_rules::{self, TunnelRule},
    };
    let tunnel = |n: usize, host: &str| -> TunnelRule {
        serde_json::from_value(json!({"id":format!("{:016x}", 0x1000 + n),"name":"t","host_id":host,
            "forward":{"kind":"local","bind_address":"127.0.0.1","port":15432,"target_host":"db.internal","target_port":5432}}))
        .unwrap()
    };
    let f = fixture(true);
    crate::sync::record_commands::edit_records(&f.peer.env(), |s, now| {
        let mut next = s.clone();
        for n in 0..2 {
            let rule = tunnel(n, &"a".repeat(16));
            next = tunnel_rules::set(&next, None, &rule.id.clone(), None, Some(rule), now)
                .map_err(|e| AppError::Other(e.to_string()))?;
        }
        Ok(next)
    })
    .unwrap();
    let s = service(&f);
    // The library's Catalog holds 255 short tunnels, far from its byte limit; this device's two make 257.
    catalog_edit(&f, &mut s.rows.lock().unwrap(), |catalog| {
        let mut n = 100;
        while catalog.tunnels.len() < 255 {
            catalog.tunnels.push(tunnel(n, &"c".repeat(16)));
            n += 1;
        }
    });
    api::with_test_transport(&f.origin, &s.server.url(), || {
        let env = f.peer.env();
        let scope = Scope::from_state(&record_runtime::snapshot(&env).unwrap().0).unwrap();
        let error = migration_flow::prepare(&env, &scope)
            .err()
            .expect("the merge is refused");
        assert_ne!(error.to_string(), transports::NO_ROOM);
        assert_eq!(error.to_string(), "Invalid central sync protocol data.");
    });
}
