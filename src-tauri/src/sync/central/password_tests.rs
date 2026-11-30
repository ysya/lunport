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
