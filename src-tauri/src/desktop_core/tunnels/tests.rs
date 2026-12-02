use super::*;
use crate::desktop_core::{tests::open_fixture, HostDraft};
use crate::sync::testkit::MemKeychain;
use std::time::{Duration, Instant};

fn rule(host: &str) -> TunnelRule {
    TunnelRule {
        id: String::new(),
        name: "Orders".into(),
        host_id: host.into(),
        forward: ForwardSpec {
            kind: ForwardKind::Local,
            bind_address: "127.0.0.1".into(),
            port: 0,
            target_host: "127.0.0.1".into(),
            target_port: 5432,
        },
    }
}

#[test]
fn saved_tunnels_reject_stale_updates_and_keep_distinct_forward_types() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    core.create_host(&HostDraft {
        alias: "web-1".into(),
        hostname: "web-1".into(),
        user: "frank".into(),
        port: 22,
    })
    .unwrap();
    let host = core.tunnel_catalog().unwrap().hosts.remove(0).0;
    assert!(core.save_tunnel(None, rule("00000000000000d1")).is_err());
    for kind in [
        ForwardKind::Local,
        ForwardKind::Remote,
        ForwardKind::Dynamic,
    ] {
        let mut draft = rule(&host);
        draft.forward.kind = kind;
        if kind == ForwardKind::Dynamic {
            draft.forward.target_host.clear();
            draft.forward.target_port = 0;
        }
        core.save_tunnel(None, draft).unwrap();
        let row = core.tunnel_catalog().unwrap().rows.remove(0);
        let mut updated = row.view.rule.clone();
        updated.name = "Changed".into();
        core.save_tunnel(Some(&row.view.rule), updated.clone())
            .unwrap();
        assert!(core
            .save_tunnel(Some(&row.view.rule), updated.clone())
            .is_err());
        assert!(core.delete_tunnel(&row.view.rule).is_err());
        assert!(core.start_tunnel(&row.view.rule).is_err());
        core.delete_tunnel(&updated).unwrap();
        assert!(core.tunnel_catalog().unwrap().rows.is_empty());
    }
}

#[cfg(unix)]
#[test]
#[ignore = "requires OpenSSH server tools"]
fn loopback_tunnel_binds_approvals_to_start_transfers_and_stops() {
    use crate::session::{app::AppKeyStore, auth::KeyStore};
    use crate::ssh::testing::harness::{self, Sshd, SshdOptions};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    core.generate_key("tunnel-key").unwrap();
    let key = core.snapshot().unwrap().keys.remove(0);
    let public = AppKeyStore { app: core.clone() }
        .key(&key.id)
        .unwrap()
        .public_key;
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssh = Sshd::start(
        &harness::tools().expect("OpenSSH tools"),
        SshdOptions {
            authorized_keys: vec![public],
            extra_config: vec![format!("PermitOpen 127.0.0.1:{port}")],
            ..Default::default()
        },
    );
    core.create_host_with_key(
        &HostDraft {
            alias: "web-1".into(),
            hostname: "127.0.0.1".into(),
            port: ssh.port,
            user: ssh.user.clone(),
        },
        Some(&key),
    )
    .unwrap();
    let mut draft = rule(&core.tunnel_catalog().unwrap().hosts[0].0);
    draft.forward.target_port = port;
    core.save_tunnel(None, draft).unwrap();
    let saved = core.tunnel_catalog().unwrap().rows[0].view.rule.clone();
    let wait = |condition: &dyn Fn(&TunnelRow) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let row = core.tunnel_catalog().unwrap().rows.remove(0);
            if condition(&row) {
                return row;
            }
            assert!(
                Instant::now() < deadline,
                "tunnel phase {:?}, error {:?}",
                row.view.live.phase,
                row.view.live.forwarding.error
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    core.start_tunnel(&saved).unwrap();
    assert!(core.start_tunnel(&saved).is_err());
    assert!(core.delete_tunnel(&saved).is_err());
    let retargeted = wait(&|r| r.prompt.is_some());
    let mut changed = saved.clone();
    changed.forward.target_port = if port == u16::MAX { port - 1 } else { port + 1 };
    core.with_env(|env| {
        record_commands::edit_records(env, |state, now| {
            tunnel_rules::set(
                state,
                None,
                &saved.id,
                Some(&saved),
                Some(changed.clone()),
                now,
            )
            .map_err(|e| AppError::Other(transports::refusal(e)))
        })
    })
    .unwrap();
    let Some(Prompt::HostKey(question)) = retargeted.prompt.as_ref() else {
        panic!("expected a host-key question")
    };
    let refreshed = core.tunnel_catalog().unwrap().rows.remove(0);
    assert!(refreshed.view.changed);
    assert!(core
        .answer_tunnel(
            &refreshed,
            retargeted.prompt.as_ref().unwrap(),
            Some(question.fingerprint.clone())
        )
        .is_err());
    wait(&|r| matches!(r.view.live.phase, TunnelPhase::Stopped));
    core.save_tunnel(Some(&changed), saved.clone()).unwrap();
    core.start_tunnel(&saved).unwrap();
    let first = wait(&|r| r.prompt.is_some());
    core.stop_tunnel(&first).unwrap();
    wait(&|r| matches!(r.view.live.phase, TunnelPhase::Stopped));
    core.start_tunnel(&saved).unwrap();
    let second = wait(&|r| r.prompt.is_some());
    assert!(core.stop_tunnel(&first).is_err());
    assert!(core
        .answer_tunnel(
            &second,
            first.prompt.as_ref().unwrap(),
            Some("fixture".into())
        )
        .is_err());
    let prompt = second.prompt.as_ref().unwrap();
    let Prompt::HostKey(request) = prompt else {
        panic!("expected a host-key question")
    };
    core.answer_tunnel(&second, prompt, Some(request.fingerprint.clone()))
        .unwrap();
    let running = wait(&|r| matches!(r.view.live.phase, TunnelPhase::Running));
    assert_eq!(core.active_tunnels(), 1);
    let worker = std::thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut text = [0; 4];
        stream.read_exact(&mut text).unwrap();
        stream.write_all(&text).unwrap();
    });
    let mut client = TcpStream::connect(("127.0.0.1", running.view.live.forwarding.port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(b"ping").unwrap();
    let mut echo = [0; 4];
    client.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"ping");
    worker.join().unwrap();
    core.stop_tunnel(&running).unwrap();
    wait(&|r| matches!(r.view.live.phase, TunnelPhase::Stopped));
    assert_eq!(core.active_tunnels(), 0);
    core.stop_tunnels_on_quit();
    assert_eq!(
        core.start_tunnel(&saved).unwrap_err(),
        "The desktop is closing."
    );
    assert!(TcpStream::connect(("127.0.0.1", running.view.live.forwarding.port)).is_err());
}
