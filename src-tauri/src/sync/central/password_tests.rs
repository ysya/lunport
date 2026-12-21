use super::*;
use crate::sync::{
    central::{append_library_for_test, projection_capture},
    records_v3::{HostPayload, HostScope},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
const HOST: &str = "000000000000a099";
fn fixture() -> (SyncStateV3, VaultKeys, DeviceKeys) {
    let (s, k, _) = super::super::library_fixture_for_test();
    let payload:HostPayload=serde_json::from_value(serde_json::json!({"schema":2,"alias":"password-test","hostname":"fixture-password.invalid","user":"fixture","auth":"password"})).unwrap();
    let s = repo::create_host(&s, HOST, HostScope::Local, payload, 111).unwrap();
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    (s, k, signer)
}
fn material(state: &SyncStateV3, value: &str) -> Data {
    Data::Password(Material {
        binding: Binding::Host(binding(&repo::get_host(state, HOST).unwrap()).unwrap()),
        nonce: crypto::random_id(16).unwrap(),
        value: Zeroizing::new(value.into()),
    })
}
#[test]
fn password_sync_encrypts_exact_bytes_and_public_capture_cannot_erase_a_secret_or_its_conflict() {
    let (state, keys, signer) = fixture();
    let host = repo::get_host(&state, HOST).unwrap();
    let id = identity(&host);
    let opaque = id.opaque(&keys).unwrap();
    let mut candidate = enqueue(
        &state,
        &keys,
        &signer,
        id.clone(),
        material(&state, " SYNTHETIC PASSWORD ∎ "),
    )
    .unwrap();
    let record = &candidate
        .local
        .central
        .as_ref()
        .unwrap()
        .replica
        .as_ref()
        .unwrap()
        .pending[&opaque]
        .latest;
    let admitted = open(&candidate, &keys, &record.envelope, &record.content_hash).unwrap();
    assert!(matches!(admitted.data,Data::Password(ref p) if &*p.value==" SYNTHETIC PASSWORD ∎ "));
    assert!(!serde_json::to_string(&candidate)
        .unwrap()
        .contains("SYNTHETIC PASSWORD"));
    candidate = projection_capture::public_candidate(&candidate, &keys, &signer).unwrap();
    assert!(
        !candidate
            .local
            .central
            .as_ref()
            .unwrap()
            .replica
            .as_ref()
            .unwrap()
            .pending[&opaque]
            .latest
            .envelope
            .header
            .deleted
    );
    let other = material(&state, "OTHER SYNTHETIC PASSWORD");
    append_library_for_test(&mut candidate, &keys, id.clone(), other);
    let before = candidate.clone();
    let captured = projection_capture::public_candidate(&candidate, &keys, &signer).unwrap();
    let replica = captured
        .local
        .central
        .as_ref()
        .unwrap()
        .replica
        .as_ref()
        .unwrap();
    assert!(!replica.conflicts[&opaque].is_empty());
    assert_eq!(
        replica.pending[&opaque],
        before
            .local
            .central
            .as_ref()
            .unwrap()
            .replica
            .as_ref()
            .unwrap()
            .pending[&opaque]
    );
    // Host removal creates a real encrypted delete rather than merely omitting the private row.
    let host = repo::get_host(&captured, HOST).unwrap();
    let removed = repo::delete_host(&captured, HOST, &host.revision, 999).unwrap();
    let removed = capture_removed(&removed, &keys, &signer).unwrap();
    assert!(
        removed
            .local
            .central
            .as_ref()
            .unwrap()
            .replica
            .as_ref()
            .unwrap()
            .pending[&opaque]
            .latest
            .envelope
            .header
            .deleted
    );
}
#[test]
fn password_sync_rejects_oversize_malformed_substituted_or_modified_material_without_echoing_it() {
    let (state, keys, signer) = fixture();
    let id = identity(&repo::get_host(&state, HOST).unwrap());
    for value in ["".to_string(), "X".repeat(16 * 1024 + 1)] {
        assert!(payload::encode(&id, &material(&state, &value)).is_err());
    }
    let data = material(&state, "SYNTHETIC PASSWORD");
    let bytes = payload::encode(&id, &data).unwrap();
    let mut other = id.clone();
    other.id = "000000000000a098".into();
    let candidate = enqueue(&state, &keys, &signer, id.clone(), data).unwrap();
    let opaque = id.opaque(&keys).unwrap();
    let draft = &candidate
        .local
        .central
        .as_ref()
        .unwrap()
        .replica
        .as_ref()
        .unwrap()
        .pending[&opaque]
        .latest;
    let mut substituted = draft.envelope.clone();
    substituted.header.record_id = other.opaque(&keys).unwrap();
    assert!(open(&candidate, &keys, &substituted, &draft.content_hash).is_err());
    assert!(open(&candidate, &keys, &draft.envelope, &"0".repeat(64)).is_err());
    // Parsing errors from the native admission boundary are fixed diagnostics.
    let invalid = Zeroizing::new(String::from_utf8(bytes.to_vec()).unwrap().replace(
        "\"payload\":{",
        "\"payload\":{\"unknown_secret\":\"SYNTHETIC PASSWORD\",",
    ));
    let error = payload::admit_snapshot("password", false, invalid.as_bytes())
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("SYNTHETIC PASSWORD"));
    assert!(
        other.opaque(&keys).unwrap()
            != identity(&repo::get_host(&state, HOST).unwrap())
                .opaque(&keys)
                .unwrap()
    );
}
#[test]
fn password_sync_retains_exact_sent_operations_and_newer_local_edits() {
    let (state, keys, signer) = fixture();
    let id = identity(&repo::get_host(&state, HOST).unwrap());
    let opaque = id.opaque(&keys).unwrap();
    let mut state = enqueue(
        &state,
        &keys,
        &signer,
        id.clone(),
        material(&state, "sent password A"),
    )
    .unwrap();
    let pending = state
        .local
        .central
        .as_mut()
        .unwrap()
        .replica
        .as_mut()
        .unwrap()
        .pending
        .get_mut(&opaque)
        .unwrap();
    let sent = pending.latest.clone();
    pending.sent = Some(sent.clone());
    let next = enqueue(
        &state,
        &keys,
        &signer,
        id,
        material(&state, "newer password B"),
    )
    .unwrap();
    let pending = &next
        .local
        .central
        .as_ref()
        .unwrap()
        .replica
        .as_ref()
        .unwrap()
        .pending[&opaque];
    assert_eq!(pending.sent.as_ref(), Some(&sent));
    assert!(pending.latest.local_revision > sent.local_revision);
    let value = open(
        &next,
        &keys,
        &pending.latest.envelope,
        &pending.latest.content_hash,
    )
    .unwrap();
    assert!(matches!(value.data,Data::Password(ref value) if &*value.value=="newer password B"));
}
#[test]
fn password_sync_rejects_stale_editor_and_wrong_account_before_changing_saved_material() {
    let d = crate::sync::record_import::central_local::tests::fixture();
    let payload:HostPayload=serde_json::from_value(serde_json::json!({"schema":2,"alias":"fenced-password","hostname":"fenced.invalid","user":"fixture","auth":"password"})).unwrap();
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        repo::create_host(s, HOST, HostScope::Local, payload.clone(), now).map_err(|_| invalid())
    })
    .unwrap();
    let (state, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let host = repo::get_host(&state, HOST).unwrap();
    let expected = central_local::invocation(&state)
        .unwrap()
        .with_generation(generation);
    assert!(change(
        &d.env(),
        HOST,
        &host.revision,
        generation + 1,
        Some(&expected),
        Some("never submitted")
    )
    .is_err());
    assert!(change(
        &d.env(),
        HOST,
        &host.revision,
        generation,
        None,
        Some("never submitted")
    )
    .is_err());
    assert_eq!(record_runtime::snapshot(&d.env()).unwrap().0, state);
    change(
        &d.env(),
        HOST,
        &host.revision,
        generation,
        Some(&expected),
        Some("correct synthetic password"),
    )
    .unwrap();
    assert_eq!(
        read(&d.env(), HOST).unwrap().as_deref().map(String::as_str),
        Some("correct synthetic password")
    );
    assert!(change(
        &d.env(),
        HOST,
        &host.revision,
        generation,
        Some(&expected),
        None
    )
    .is_err());
    assert_eq!(
        read(&d.env(), HOST).unwrap().as_deref().map(String::as_str),
        Some("correct synthetic password")
    );
}

// ---- A password that belongs to a database ----

const DB: &str = "00000000000000d1";
const VIA: &str = "aaaaaaaaaaaaaaaa";
/// A synthetic certificate block; only its bytes are hashed.
const CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ2FTeW50aGV0aWM=\n-----END CERTIFICATE-----\n";
fn database_binding() -> DatabaseBinding {
    DatabaseBinding {
        kind: "postgres".into(),
        host: "db.example.com".into(),
        port: 5432,
        user: "app".into(),
        via_host: Some(VIA.into()),
        ca_sha256: Some(crypto::hash(CA_PEM.as_bytes())),
        tls: crate::sync::databases::TlsMode::VerifyFull,
        rds: None,
    }
}
fn database_material(binding: DatabaseBinding, value: &str) -> Material {
    Material {
        binding: Binding::Database(binding),
        nonce: "0".repeat(32),
        value: Zeroizing::new(value.into()),
    }
}
fn database_identity() -> Identity {
    Identity {
        kind: "password".into(),
        id: DB.into(),
        scope: None,
    }
}
fn record_header(id: &Identity, keys: &VaultKeys) -> RecordHeader {
    RecordHeader {
        origin: "https://relay.test".into(),
        account_id: "a".repeat(64),
        genesis_hash: "b".repeat(64),
        vault_id: "c".repeat(64),
        record_id: id.opaque(keys).unwrap(),
        key_epoch: "1".into(),
        membership_head: "b".repeat(64),
        author: "d".repeat(32),
        operation_id: "e".repeat(32),
        expected_revision: "0".into(),
        kind: id.kind.clone(),
        deleted: false,
    }
}
#[test]
fn an_ssh_password_record_keeps_its_bytes() {
    let material = Material {
        binding: Binding::Host(HostBinding {
            hostname: "web-1.example.com".into(),
            port: 22,
            user: "frank".into(),
        }),
        nonce: "0".repeat(32),
        value: Zeroizing::new("secret".into()),
    };
    assert_eq!(
        serde_json::to_string(&material.outgoing()).unwrap(),
        r#"{"binding":{"hostname":"web-1.example.com","port":22,"user":"frank"},"nonce":"00000000000000000000000000000000","value":"secret"}"#
    );
}
#[test]
fn a_database_password_round_trips_under_an_account_identity() {
    let keys = VaultKeys::generate().unwrap();
    let id = database_identity();
    let data = Data::Password(database_material(database_binding(), "synthetic database password"));
    let bytes = payload::encode(&id, &data).unwrap();
    let admitted = payload::admit(&keys, &record_header(&id, &keys), &bytes).unwrap();
    assert_eq!(admitted.identity, id);
    let Data::Password(material) = admitted.data else { panic!("expected a password") };
    assert!(material.binding == Binding::Database(database_binding()));
    assert_eq!(&*material.value, "synthetic database password");
    let direct = DatabaseBinding { via_host: None, ca_sha256: None, ..database_binding() };
    let bytes = payload::encode(&id, &Data::Password(database_material(direct.clone(), "x"))).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains(r#""via_host":null,"ca_sha256":null,"tls":"verify_full""#), "{text}");
    let Data::Password(material) = payload::admit(&keys, &record_header(&id, &keys), &bytes).unwrap().data else { panic!("expected a password") };
    assert!(material.binding == Binding::Database(direct));
}
#[test]
fn a_database_binding_does_not_parse_as_a_host_binding() {
    let database = serde_json::to_string(&database_binding()).unwrap();
    assert!(serde_json::from_str::<HostBinding>(&database).is_err());
    let host = serde_json::to_string(&HostBinding { hostname: "web-1".into(), port: 22, user: "frank".into() }).unwrap();
    assert!(serde_json::from_str::<DatabaseBinding>(&host).is_err());
}
#[test]
fn a_binding_must_match_its_identity() {
    let host = Data::Password(Material {
        binding: Binding::Host(HostBinding { hostname: "web-1".into(), port: 22, user: "frank".into() }),
        nonce: "0".repeat(32),
        value: Zeroizing::new("secret".into()),
    });
    assert!(payload::encode(&database_identity(), &host).is_err());
    let scoped = Identity { scope: Some(HostScope::Local), ..database_identity() };
    assert!(payload::encode(&scoped, &host).is_ok());
    let database = Data::Password(database_material(database_binding(), "secret"));
    assert!(payload::encode(&scoped, &database).is_err());
    assert!(payload::encode(&database_identity(), &database).is_ok());
}
#[test]
fn a_database_binding_is_checked() {
    assert!(database_material(database_binding(), "a password with spaces").validate().is_ok());
    let spaced = DatabaseBinding { user: "app user".into(), ..database_binding() };
    assert!(database_material(spaced, "secret").validate().is_ok(), "a database user may hold a space");
    let at_most = "x".repeat(1024);
    assert!(database_material(database_binding(), &at_most).validate().is_ok());
    let refused: Vec<(&str, DatabaseBinding)> = vec![
        ("kind sqlite", DatabaseBinding { kind: "sqlite".into(), ..database_binding() }),
        ("an empty host", DatabaseBinding { host: String::new(), ..database_binding() }),
        ("port 0", DatabaseBinding { port: 0, ..database_binding() }),
        ("an empty user", DatabaseBinding { user: String::new(), ..database_binding() }),
        ("a short via_host", DatabaseBinding { via_host: Some("a".repeat(15)), ..database_binding() }),
        ("an uppercase via_host", DatabaseBinding { via_host: Some("A".repeat(16)), ..database_binding() }),
        ("a short ca_sha256", DatabaseBinding { ca_sha256: Some("a".repeat(63)), ..database_binding() }),
        ("an uppercase ca_sha256", DatabaseBinding { ca_sha256: Some("A".repeat(64)), ..database_binding() }),
    ];
    for (what, binding) in refused {
        assert!(database_material(binding, "secret").validate().is_err(), "{what}");
    }
    assert!(database_material(database_binding(), &"x".repeat(1025)).validate().is_err(), "a value longer than 1024 bytes");
    assert!(database_material(database_binding(), "line\nbreak").validate().is_err(), "a value with a control character");
    assert!(database_material(database_binding(), "").validate().is_err(), "an empty value");
}
#[test]
fn the_key_of_a_binding_is_what_the_keychain_entry_holds() {
    use crate::sync::databases::{tests::{database, postgres, sqlite}, DatabaseNetwork, ServerTarget};
    use sha2::Digest as _;
    let server = ServerTarget { ca_pem: Some(CA_PEM.into()), ..postgres(DB).server.unwrap() };
    let db = crate::sync::databases::SavedDatabase {
        network: DatabaseNetwork::Private,
        via_host: Some(VIA.into()),
        server: Some(server),
        ..postgres(DB)
    };
    let ca = format!("{:x}", sha2::Sha256::digest(CA_PEM.as_bytes()));
    let binding = DatabaseBinding::of(&db).unwrap();
    assert_eq!(
        binding.key(),
        serde_json::to_string(&("postgres", "db.example.com", 5432u16, "app", Some(VIA), Some(ca.as_str()))).unwrap()
    );
    assert!(binding == database_binding());
    assert!(DatabaseBinding::of(&sqlite(DB)).is_none());
    assert!(DatabaseBinding::of(&database(DB)).is_none(), "a Cloud SQL instance");
}

#[test]
fn rds_passwords_are_bound_to_the_aws_account_and_route_and_never_used_for_iam() {
    let mut db = databases::tests::rds(DB);
    let direct = DatabaseBinding::of(&db).unwrap();
    let ordinary = DatabaseBinding { rds: None, ..direct.clone() };
    assert_ne!(direct.key(), ordinary.key());
    db.server.as_mut().unwrap().rds.as_mut().unwrap().ssm_instance = Some("i-0123456789abcdef0".into());
    let forwarded = DatabaseBinding::of(&db).unwrap();
    assert_ne!(direct.key(), forwarded.key());
    let written = serde_json::to_string(&database_material(forwarded.clone(), "synthetic").outgoing()).unwrap();
    let material: Material = serde_json::from_str(&written).unwrap();
    material.validate().unwrap();
    assert!(material.binding == Binding::Database(forwarded.clone()));
    db.server.as_mut().unwrap().rds.as_mut().unwrap().account_id = "111122223333".into();
    assert_ne!(forwarded.key(), DatabaseBinding::of(&db).unwrap().key());
    db.server.as_mut().unwrap().rds.as_mut().unwrap().iam = true;
    assert!(DatabaseBinding::of(&db).is_none());
    let invalid = DatabaseBinding { rds: db.rds().cloned(), ..forwarded };
    assert!(database_material(invalid, "synthetic").validate().is_err());
}

// ---- Reading, changing and removing a database's password ----

use crate::sync::{databases, testkit::TestDevice, transports};
/// `state` with the PostgreSQL database `id` saved in its library.
fn with_database(state: &SyncStateV3, id: &str) -> SyncStateV3 {
    assert!(transports::central_library(state));
    databases::set(state, id, None, Some(databases::tests::postgres(id)), 112).unwrap()
}
fn postgres_binding(id: &str) -> DatabaseBinding {
    DatabaseBinding::of(&databases::tests::postgres(id)).unwrap()
}
fn password_of(id: &str, value: &str) -> Data {
    Data::Password(Material {
        binding: Binding::Database(postgres_binding(id)),
        nonce: crypto::random_id(16).unwrap(),
        value: Zeroizing::new(value.into()),
    })
}
fn identity_of(id: &str) -> Identity {
    Identity { kind: "password".into(), id: id.into(), scope: None }
}
/// A device whose library holds the PostgreSQL database `DB`.
fn device_with_database() -> TestDevice {
    let d = crate::sync::record_import::central_local::tests::fixture();
    crate::sync::record_commands::edit_records(&d.env(), |s, _| Ok(with_database(s, DB))).unwrap();
    d
}
fn device_state(d: &TestDevice) -> (SyncStateV3, u64) {
    record_runtime::snapshot(&d.env()).unwrap()
}
/// The device's library, for its vault keys.
fn device_library(d: &TestDevice) -> Context {
    let state = device_state(d).0;
    Context::load(&d.env(), &state).unwrap()
}
/// Installs what `change` turns the device's state into, as a sync round would.
fn install(d: &TestDevice, change: impl FnOnce(&SyncStateV3) -> SyncStateV3) {
    let (state, generation) = device_state(d);
    record_runtime::commit_candidate(&d.env(), generation, change(&state)).unwrap();
}
fn pending_deleted(state: &SyncStateV3, keys: &VaultKeys, id: &Identity) -> Option<bool> {
    let replica = state.local.central.as_ref()?.replica.as_ref()?;
    replica.pending.get(&id.opaque(keys).unwrap()).map(|p| p.latest.envelope.header.deleted)
}
#[test]
fn a_database_password_is_read_back_with_its_binding() {
    let d = device_with_database();
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Absent));
    let library = device_library(&d);
    let keys = library.keys();
    install(&d, |s| {
        let mut s = s.clone();
        append_library_for_test(&mut s, keys, identity_of(DB), password_of(DB, "published database password"));
        s
    });
    let DatabaseLogin::Saved { binding, nonce, value, settled } = read_database(&d.env(), DB).unwrap() else { panic!("expected a saved password") };
    assert!(binding == postgres_binding(DB));
    assert!(super::super::wire::hex(&nonce, 32));
    assert_eq!(&*value, "published database password");
    assert!(settled, "a published record with nothing pending is settled");
    change_database(&d.env(), DB, Some((&postgres_binding(DB), "changed database password"))).unwrap();
    let DatabaseLogin::Saved { binding, nonce: changed, value, settled } = read_database(&d.env(), DB).unwrap() else { panic!("expected a saved password") };
    assert!(binding == postgres_binding(DB));
    assert_eq!(&*value, "changed database password");
    assert!(changed != nonce, "a change takes a fresh nonce");
    assert!(!settled, "a change waits in pending until it is published");
    assert!(!serde_json::to_string(&device_state(&d).0).unwrap().contains("changed database password"));
}
#[test]
fn a_removed_database_password_reads_as_removed() {
    let d = device_with_database();
    change_database(&d.env(), DB, Some((&postgres_binding(DB), "synthetic database password"))).unwrap();
    change_database(&d.env(), DB, None).unwrap();
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Removed));
    let removed = device_state(&d);
    change_database(&d.env(), DB, None).unwrap();
    assert!(device_state(&d) == removed, "a password already removed is not removed again");
}
#[test]
fn a_database_password_in_conflict_is_not_handed_out() {
    let d = device_with_database();
    change_database(&d.env(), DB, Some((&postgres_binding(DB), "this device's password"))).unwrap();
    let library = device_library(&d);
    let keys = library.keys();
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    install(&d, |s| {
        let mut s = s.clone();
        append_library_for_test(&mut s, keys, identity_of(DB), password_of(DB, "another device's password"));
        projection_capture::public_candidate(&s, keys, &signer).unwrap()
    });
    let opaque = identity_of(DB).opaque(keys).unwrap();
    let state = device_state(&d).0;
    assert!(state.local.central.as_ref().unwrap().replica.as_ref().unwrap().conflicts.contains_key(&opaque));
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Conflict));
}
#[test]
fn a_password_for_other_settings_than_the_record_names_is_superseded() {
    let d = device_with_database();
    let before = device_state(&d);
    let other = DatabaseBinding { port: 6432, ..postgres_binding(DB) };
    let refused = change_database(&d.env(), DB, Some((&other, "synthetic database password"))).err().unwrap();
    assert!(crate::sync::runtime::is_superseded(&refused));
    assert!(!refused.to_string().contains("synthetic database password"));
    const UNKNOWN: &str = "00000000000000d9";
    let refused = change_database(&d.env(), UNKNOWN, Some((&postgres_binding(UNKNOWN), "synthetic database password"))).err().unwrap();
    assert!(crate::sync::runtime::is_superseded(&refused), "a database the library does not hold");
    change_database(&d.env(), UNKNOWN, None).unwrap();
    assert!(device_state(&d) == before, "nothing was written");
    assert!(read_database(&d.env(), UNKNOWN).is_err(), "only a database the library holds is read");
}
#[test]
fn a_database_password_whose_database_is_live_is_kept() {
    let (state, keys, signer) = fixture();
    let state = with_database(&state, DB);
    let state = enqueue(&state, &keys, &signer, identity_of(DB), password_of(DB, "synthetic database password")).unwrap();
    assert!(capture_removed(&state, &keys, &signer).unwrap() == state);
}
#[test]
fn a_database_password_whose_database_is_not_known_yet_is_kept() {
    let (mut state, keys, signer) = fixture();
    assert!(transports::central_library(&state));
    append_library_for_test(&mut state, &keys, identity_of(DB), password_of(DB, "synthetic database password"));
    assert!(databases::library_database(&state, DB).is_none() && !databases::deleted_in_library(&state, DB));
    assert!(capture_removed(&state, &keys, &signer).unwrap() == state, "a password may arrive before the Catalog that names its database");
}
#[test]
fn deleting_a_database_removes_its_password() {
    let (state, keys, signer) = fixture();
    let state = with_database(&state, DB);
    let mut state = state;
    append_library_for_test(&mut state, &keys, identity_of(DB), password_of(DB, "synthetic database password"));
    let removed = databases::set(&state, DB, Some(&databases::tests::postgres(DB)), None, 113).unwrap();
    assert!(databases::deleted_in_library(&removed, DB));
    let captured = capture_removed(&removed, &keys, &signer).unwrap();
    assert_eq!(pending_deleted(&captured, &keys, &identity_of(DB)), Some(true));
}
#[test]
fn a_host_and_a_database_with_one_id_keep_their_own_passwords() {
    let d = crate::sync::record_import::central_local::tests::fixture();
    let payload: HostPayload = serde_json::from_value(serde_json::json!({"schema":2,"alias":"web-1","hostname":"web-1.example.com","user":"frank","auth":"password"})).unwrap();
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        let s = repo::create_host(s, HOST, HostScope::Local, payload.clone(), now).map_err(|_| invalid())?;
        Ok(with_database(&s, HOST))
    })
    .unwrap();
    let (state, generation) = device_state(&d);
    let host = repo::get_host(&state, HOST).unwrap();
    let invocation = central_local::invocation(&state).unwrap().with_generation(generation);
    change(&d.env(), HOST, &host.revision, generation, Some(&invocation), Some("synthetic SSH password")).unwrap();
    change_database(&d.env(), HOST, Some((&postgres_binding(HOST), "synthetic database password"))).unwrap();
    assert_eq!(read(&d.env(), HOST).unwrap().as_deref().map(String::as_str), Some("synthetic SSH password"));
    let DatabaseLogin::Saved { value, .. } = read_database(&d.env(), HOST).unwrap() else { panic!("expected a saved password") };
    assert_eq!(&*value, "synthetic database password");
    let library = device_library(&d);
    let keys = library.keys();
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    let (state, _) = device_state(&d);
    let host = repo::get_host(&state, HOST).unwrap();
    let removed = repo::delete_host(&state, HOST, &host.revision, 999).unwrap();
    let captured = capture_removed(&removed, keys, &signer).unwrap();
    assert_eq!(pending_deleted(&captured, keys, &identity(&host)), Some(true), "the host's password goes with the host");
    assert_eq!(pending_deleted(&captured, keys, &identity_of(HOST)), Some(false), "the database's password stays");
}

// ---- Adopting a database's keychain password ----

use crate::session::database_secrets::{DatabaseSecrets, KeychainLogins};
use crate::sync::databases::{SavedDatabase, ServerTarget, TlsMode};
/// Saves `password` in the device's keychain for `db`, the way the Database page saves it.
fn save_in_keychain(d: &TestDevice, db: &SavedDatabase, password: &str) {
    DatabaseSecrets::new().store(&KeychainLogins(&d.keychain), db, Zeroizing::new(password.into()), true).unwrap();
}
fn with_tls(db: SavedDatabase, tls: TlsMode) -> SavedDatabase {
    SavedDatabase { server: Some(ServerTarget { tls, ..db.server.clone().unwrap() }), ..db }
}
/// Runs the adoption on the device's state, as a sync round does, and installs what it writes.
fn adopt(d: &TestDevice) -> bool {
    let (state, _) = device_state(d);
    let library = device_library(d);
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    let adopted = adopt_saved_databases(&d.env(), &state, library.keys(), &signer).unwrap();
    let changed = adopted != state;
    install(d, |_| adopted);
    changed
}
#[test]
fn a_keychain_password_follows_its_database_into_the_library() {
    let d = device_with_database();
    save_in_keychain(&d, &databases::tests::postgres(DB), "keychain database password");
    assert!(adopt(&d));
    let DatabaseLogin::Saved { binding, value, settled, .. } = read_database(&d.env(), DB).unwrap() else { panic!("expected a saved password") };
    assert!(binding == postgres_binding(DB));
    assert_eq!(&*value, "keychain database password");
    assert!(!settled, "the adopted password waits to be published");
    assert!(!serde_json::to_string(&device_state(&d).0).unwrap().contains("keychain database password"));
    assert!(!adopt(&d), "a database with a password record is not adopted again");
}
#[test]
fn a_keychain_password_waits_while_a_pulled_catalog_is_not_yet_read() {
    let d = device_with_database();
    save_in_keychain(&d, &databases::tests::postgres(DB), "keychain database password");
    let (settled, _) = device_state(&d);
    let library = device_library(&d);
    let keys = library.keys();
    // Another device deleted the database: the Catalog this device pulled no longer holds it, and its rows are rebuilt only later.
    let mut staged = settled.clone();
    let mut catalog = staged.local.central_projection.as_ref().unwrap().catalog.clone();
    catalog.databases.retain(|db| db.id != DB);
    catalog.collections.reverse();
    let catalog_id = Identity { kind: "meta".into(), id: "catalog".into(), scope: None };
    append_library_for_test(&mut staged, keys, catalog_id, Data::Catalog(catalog));
    assert!(!projection_capture::catalog_settled(&staged, keys).unwrap());
    assert!(databases::view(&staged).iter().any(|row| row.database.id == DB), "the rows still hold the database");
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    assert!(adopt_saved_databases(&d.env(), &staged, keys, &signer).unwrap() == staged, "nothing is adopted while the Catalog is not settled");
    // With the Catalog read and the database still there, it is adopted.
    assert!(projection_capture::catalog_settled(&settled, keys).unwrap());
    let adopted = adopt_saved_databases(&d.env(), &settled, keys, &signer).unwrap();
    assert!(has_row(&adopted, keys, &identity_of(DB)).unwrap());
}
#[test]
fn a_keychain_password_saved_under_a_weaker_tls_mode_is_adopted_with_the_records_mode() {
    let d = device_with_database();
    save_in_keychain(&d, &with_tls(databases::tests::postgres(DB), TlsMode::Require), "keychain database password");
    assert!(adopt(&d));
    let DatabaseLogin::Saved { binding, value, .. } = read_database(&d.env(), DB).unwrap() else { panic!("expected a saved password") };
    assert!(binding == postgres_binding(DB));
    assert_eq!(binding.tls, TlsMode::VerifyFull);
    assert_eq!(&*value, "keychain database password");
}
#[test]
fn a_keychain_password_for_other_settings_is_not_adopted() {
    let other_port = || {
        let db = databases::tests::postgres(DB);
        SavedDatabase { server: Some(ServerTarget { port: 6432, ..db.server.clone().unwrap() }), ..db }
    };
    let d = device_with_database();
    save_in_keychain(&d, &other_port(), "other settings password");
    assert!(!adopt(&d), "another port");
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Absent));
    // A password saved to be sent over verified TLS is not uploaded for a record that would send it over less.
    let d = crate::sync::record_import::central_local::tests::fixture();
    let weaker = with_tls(databases::tests::postgres(DB), TlsMode::Require);
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        databases::set(s, DB, None, Some(weaker.clone()), now).map_err(|_| invalid())
    })
    .unwrap();
    save_in_keychain(&d, &databases::tests::postgres(DB), "stricter TLS password");
    assert!(!adopt(&d), "a stricter TLS mode");
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Absent));
    // An entry that is not the JSON the Database page writes is none.
    let d = device_with_database();
    d.keychain.set(&crate::session::database_secrets::login_account(DB), "not an entry").unwrap();
    assert!(!adopt(&d), "a malformed entry");
}
#[test]
fn a_removed_password_is_not_adopted_from_the_keychain_again() {
    let d = device_with_database();
    change_database(&d.env(), DB, None).unwrap();
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Removed), "removing a password never saved writes a removal");
    save_in_keychain(&d, &databases::tests::postgres(DB), "removed database password");
    assert!(!adopt(&d));
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Removed));
}
#[test]
fn a_database_this_device_keeps_for_itself_is_not_adopted() {
    let d = crate::sync::record_import::central_local::tests::fixture();
    let own = databases::tests::postgres(DB);
    install(&d, |s| databases::tests::saved_on_this_device(s, &own));
    assert!(databases::library_database(&device_state(&d).0, DB).is_none());
    save_in_keychain(&d, &own, "this device's database password");
    assert!(!adopt(&d));
    // Nor one the library does not hold at all.
    const ELSEWHERE: &str = "00000000000000d7";
    save_in_keychain(&d, &databases::tests::postgres(ELSEWHERE), "unknown database password");
    assert!(!adopt(&d));
}
#[test]
fn removing_a_password_in_conflict_leaves_the_conflict() {
    let d = device_with_database();
    change_database(&d.env(), DB, Some((&postgres_binding(DB), "this device's password"))).unwrap();
    let library = device_library(&d);
    let keys = library.keys();
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    install(&d, |s| {
        let mut s = s.clone();
        append_library_for_test(&mut s, keys, identity_of(DB), password_of(DB, "another device's password"));
        projection_capture::public_candidate(&s, keys, &signer).unwrap()
    });
    change_database(&d.env(), DB, None).unwrap();
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Conflict));
}
/// A keychain whose background read of one account fails, as a locked keychain's does; every other account reads as the device's.
struct Unreadable<'a> {
    keychain: &'a dyn Keychain,
    account: String,
}
impl Keychain for Unreadable<'_> {
    fn get(&self, account: &str) -> Result<Option<String>, AppError> {
        self.get_noninteractive(account)
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, AppError> {
        if account == self.account {
            return Err(AppError::Other("needs interaction: synthetic locked keychain".into()));
        }
        self.keychain.get_noninteractive(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), AppError> {
        self.keychain.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), AppError> {
        self.keychain.delete(account)
    }
}
#[test]
fn a_keychain_that_cannot_be_read_does_not_stop_the_round() {
    const READABLE: &str = "00000000000000d3";
    let d = device_with_database();
    crate::sync::record_commands::edit_records(&d.env(), |s, _| Ok(with_database(s, READABLE))).unwrap();
    save_in_keychain(&d, &databases::tests::postgres(DB), "unreadable database password");
    save_in_keychain(&d, &databases::tests::postgres(READABLE), "readable database password");
    let locked = Unreadable { keychain: &d.keychain, account: crate::session::database_secrets::login_account(DB) };
    let env = SyncEnv { keychain: &locked, ..d.env() };
    let (state, _) = device_state(&d);
    let library = device_library(&d);
    let signer = DeviceKeys::decode_secret(&B64.encode([1u8; 64])).unwrap();
    assert!(!d.runtime.database_keychain_unreadable.load(std::sync::atomic::Ordering::SeqCst));
    let adopted = adopt_saved_databases(&env, &state, library.keys(), &signer).unwrap();
    assert!(!has_row(&adopted, library.keys(), &identity_of(DB)).unwrap(), "an entry that cannot be read is tried again in a later round");
    assert!(d.runtime.database_keychain_unreadable.load(std::sync::atomic::Ordering::SeqCst), "the round says so once");
    assert!(has_row(&adopted, library.keys(), &identity_of(READABLE)).unwrap());
    install(&d, |_| adopted);
    assert!(matches!(read_database(&d.env(), DB).unwrap(), DatabaseLogin::Absent));
    assert_eq!(&*{
        let DatabaseLogin::Saved { value, .. } = read_database(&d.env(), READABLE).unwrap() else { panic!("expected a saved password") };
        value
    }, "readable database password");
}

// ---- Emptying the keychain copy of a database's password in a sync round ----

use crate::sync::testkit::MemKeychain;
use std::{collections::BTreeSet, sync::{atomic::{AtomicUsize, Ordering}, Mutex}};
/// A keychain counting its background reads, whose background read of the account `fails` fails.
struct Counting<'a> {
    keychain: &'a MemKeychain,
    reads: AtomicUsize,
    fails: Option<String>,
}
impl Keychain for Counting<'_> {
    fn get(&self, _: &str) -> Result<Option<String>, AppError> {
        panic!("a sync round reads the keychain without interaction")
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, AppError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.fails.as_deref() == Some(account) {
            return Err(AppError::Other("needs interaction: synthetic locked keychain".into()));
        }
        self.keychain.get_noninteractive(account)
    }
    fn set_noninteractive(&self, account: &str, secret: &str) -> Result<(), AppError> {
        self.keychain.set_noninteractive(account, secret)
    }
    fn set(&self, _: &str, _: &str) -> Result<(), AppError> {
        panic!("a sync round writes the keychain without interaction")
    }
    fn delete(&self, _: &str) -> Result<(), AppError> {
        panic!("a sync round deletes nothing from the keychain")
    }
}
const SETTLED: &str = "00000000000000e1";
const SETTLED_REMOVAL: &str = "00000000000000e2";
const PENDING: &str = "00000000000000e3";
const IN_CONFLICT: &str = "00000000000000e4";
const COPY: &str = "older keychain copy";
/// A library holding a settled password, a settled removal, a password waiting to be published over a published one, one in conflict
/// and a host's settled password; and a keychain holding a copy for each of the databases.
fn library_with_copies() -> (SyncStateV3, VaultKeys, DeviceKeys, MemKeychain) {
    let (mut state, keys, signer) = fixture();
    append_library_for_test(&mut state, &keys, identity_of(SETTLED), password_of(SETTLED, "published password"));
    append_library_for_test(&mut state, &keys, identity_of(SETTLED_REMOVAL), Data::Deleted);
    append_library_for_test(&mut state, &keys, identity_of(PENDING), password_of(PENDING, "published password"));
    let host_password = material(&state, "synthetic SSH password");
    let host_identity = identity(&repo::get_host(&state, HOST).unwrap());
    append_library_for_test(&mut state, &keys, host_identity, host_password);
    let state = enqueue(&state, &keys, &signer, identity_of(PENDING), password_of(PENDING, "waiting password")).unwrap();
    let mut state = enqueue(&state, &keys, &signer, identity_of(IN_CONFLICT), password_of(IN_CONFLICT, "this device's password")).unwrap();
    append_library_for_test(&mut state, &keys, identity_of(IN_CONFLICT), password_of(IN_CONFLICT, "another device's password"));
    let state = projection_capture::public_candidate(&state, &keys, &signer).unwrap();
    let replica = state.local.central.as_ref().unwrap().replica.as_ref().unwrap();
    assert!(replica.conflicts.contains_key(&identity_of(IN_CONFLICT).opaque(&keys).unwrap()));
    let keychain = MemKeychain::default();
    for id in [SETTLED, SETTLED_REMOVAL, PENDING, IN_CONFLICT] {
        keychain.set(&crate::session::database_secrets::login_account(id), COPY).unwrap();
    }
    (state, keys, signer, keychain)
}
fn copy_of(keychain: &MemKeychain, id: &str) -> Option<String> {
    keychain.entry(&crate::session::database_secrets::login_account(id))
}
/// What a sync round's capture and keychain step do, with `done` as the run's record of the databases handled.
fn round_step(state: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys, keychain: &dyn Keychain, done: &Mutex<BTreeSet<String>>) {
    let (_, settled) = projection_capture::public_candidate_settled(state, keys, signer).unwrap();
    empty_keychain_copies(keychain, done, &settled);
}
#[test]
fn a_settled_password_or_removal_empties_the_keychain_copy_once_a_run() {
    let (state, keys, signer, keychain) = library_with_copies();
    let counting = Counting { keychain: &keychain, reads: AtomicUsize::new(0), fails: None };
    let done = Mutex::default();
    round_step(&state, &keys, &signer, &counting, &done);
    assert_eq!(copy_of(&keychain, SETTLED).as_deref(), Some(""), "a settled password");
    assert_eq!(copy_of(&keychain, SETTLED_REMOVAL).as_deref(), Some(""), "a settled removal");
    assert_eq!(copy_of(&keychain, PENDING).as_deref(), Some(COPY), "a change waiting to be published");
    assert_eq!(copy_of(&keychain, IN_CONFLICT).as_deref(), Some(COPY), "a password in conflict");
    let reads = counting.reads.load(Ordering::SeqCst);
    assert_eq!(reads, 2);
    // A database whose copy was emptied in this run is not read again, even when its keychain holds something again.
    keychain.set(&crate::session::database_secrets::login_account(SETTLED), COPY).unwrap();
    round_step(&state, &keys, &signer, &counting, &done);
    assert_eq!(counting.reads.load(Ordering::SeqCst), reads, "a second round does not read the keychain again");
    // A host's password is never taken for a database's.
    assert_eq!(*done.lock().unwrap(), BTreeSet::from([SETTLED.to_string(), SETTLED_REMOVAL.to_string()]));
}
#[test]
fn a_keychain_that_cannot_be_read_does_not_stop_the_round_that_empties_copies() {
    let (state, keys, signer, keychain) = library_with_copies();
    let locked = Counting { keychain: &keychain, reads: AtomicUsize::new(0), fails: Some(crate::session::database_secrets::login_account(SETTLED)) };
    let done = Mutex::default();
    round_step(&state, &keys, &signer, &locked, &done);
    assert_eq!(copy_of(&keychain, SETTLED).as_deref(), Some(COPY), "a copy that cannot be read is left as it is");
    assert_eq!(copy_of(&keychain, SETTLED_REMOVAL).as_deref(), Some(""));
    assert!(done.lock().unwrap().contains(SETTLED), "it counts as done in this run all the same");
    let reads = locked.reads.load(Ordering::SeqCst);
    round_step(&state, &keys, &signer, &locked, &done);
    assert_eq!(locked.reads.load(Ordering::SeqCst), reads);
}
