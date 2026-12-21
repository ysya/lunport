//! The AWS API and agent are local fixtures. All SSH traffic is real.
use super::{engine, open_session_to, ShellProbe};
use crate::aws::tests::PROFILE;
use crate::ssh::{
    forward::{ForwardKind, ForwardSpec},
    testing::{
        doubles::{TestPolicy, VaultAuth},
        fixture::Server,
        harness::tools,
        proxy::{Mode, Proxy},
    },
    AuthError, AuthSource, ConnectError, Hop, HopRef, Prompt, Pty, RsaHash, Secret, Signature,
    SshEngine, Target, Transport,
};
use std::{
    fs,
    io::Read,
    net::TcpStream,
    sync::OnceLock,
    time::{Duration, Instant},
};

const ACCOUNT: &str = "123456789012";
const REGION: &str = "ap-northeast-1";
const INSTANCE: &str = "i-0123456789abcdef0";

fn ssm_hop(server: &Server) -> Hop {
    let mut hop = server.hop("web-1", "k1");
    hop.hostname = crate::aws::hostname(ACCOUNT, REGION, INSTANCE);
    hop.transport = Transport::AwsSsm {
        account_id: ACCOUNT.into(),
        region: REGION.into(),
        instance: INSTANCE.into(),
        profile: PROFILE.into(),
    };
    hop
}

struct CancelLogin {
    vault: VaultAuth,
    proxy: Proxy,
    stop_key: &'static str,
    cancelled: OnceLock<Instant>,
}

impl AuthSource for CancelLogin {
    fn connect_cancelled(&self) -> bool {
        self.cancelled.get().is_some()
    }

    fn public_key(&self, key_id: &str) -> Option<String> {
        // Stall the login immediately after the selected hop's handshake.
        if key_id == self.stop_key {
            self.proxy.set(Mode::Blackhole);
            self.cancelled.set(Instant::now()).unwrap();
        }
        self.vault.public_key(key_id)
    }

    fn sign(
        &self,
        key_id: &str,
        data: &[u8],
        rsa_hash: Option<RsaHash>,
    ) -> Result<Signature, AuthError> {
        self.vault.sign(key_id, data, rsa_hash)
    }

    fn password(&self, hop: &HopRef) -> Option<Secret> {
        self.vault.password(hop)
    }

    fn interactive(
        &self,
        hop: &HopRef,
        prompts: &[Prompt],
        deadline: Instant,
    ) -> Option<Vec<Secret>> {
        self.vault.interactive(hop, prompts, deadline)
    }
}

#[test]
fn cancelling_during_login_on_either_hop_terminates_the_ssm_session() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, &[]);
    let destination = Server::start(&tools, &[]);
    let engine = engine();
    for stop_key in ["k1", "k2"] {
        let auth = CancelLogin {
            vault: server
                .vault("k1")
                .with_key("k2", &destination.key.private_text),
            proxy: Proxy::start(server.sshd.port),
            stop_key,
            cancelled: OnceLock::new(),
        };
        let agent = crate::aws::tests::agent(auth.proxy.port, 1);
        let mut first = ssm_hop(&server);
        first.port = auth.proxy.port;
        let target = Target {
            hops: vec![first, destination.hop("destination", "k2")],
        };
        let error = engine
            .connect_chain(&target, &*TestPolicy::trusting(), &auth)
            .err()
            .unwrap();
        assert!(
            matches!(error, ConnectError::AuthAbandoned { .. }),
            "{error:?}"
        );
        assert!(auth.cancelled.get().unwrap().elapsed() < Duration::from_secs(3));
        agent.assert_closed();
    }
}

#[test]
fn ssh_works_through_session_manager() {
    let Some(tools) = tools() else { return };
    let files = tempfile::tempdir().unwrap();
    fs::write(files.path().join("sample.txt"), b"hello").unwrap();
    let server = Server::start(&tools, &["Subsystem sftp internal-sftp"]);
    let agent = crate::aws::tests::agent(server.sshd.port, 4);
    let hop = ssm_hop(&server);
    crate::aws::probe(PROFILE, ACCOUNT, REGION, INSTANCE, hop.port).unwrap();
    let engine = engine();
    let mut target = Target { hops: vec![hop] };
    let vault = server.vault("k1");
    let unknown = engine.connect(&target, &*TestPolicy::knowing_nothing(), &vault);
    assert!(
        matches!(unknown, Err(ConnectError::HostKeyUnknown { key, .. }) if key == server.host_key())
    );
    assert!(vault.sign_calls().is_empty());
    let session = open_session_to(&engine, &target, &vault);
    let wait = Duration::from_secs(20);
    assert_eq!(
        session.exec("printf hello", wait, 1024).unwrap().stdout,
        b"hello"
    );
    let shell = ShellProbe::start(
        session
            .shell(Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
            })
            .unwrap(),
    );
    shell.type_line("echo LUNPORT_$((6*7))");
    shell.wait_for_text(20, "LUNPORT_42").unwrap();
    let listing = session
        .sftp_list(&files.path().to_string_lossy(), wait)
        .unwrap();
    assert!(listing
        .entries
        .iter()
        .any(|entry| entry.name == "sample.txt"));
    let forward = session
        .forward(&ForwardSpec {
            kind: ForwardKind::Local,
            bind_address: "127.0.0.1".into(),
            port: 0,
            target_host: "127.0.0.1".into(),
            target_port: server.sshd.port,
        })
        .unwrap();
    let mut socket = TcpStream::connect(("127.0.0.1", forward.status().port)).unwrap();
    socket.set_read_timeout(Some(wait)).unwrap();
    let mut banner = [0; 4];
    socket.read_exact(&mut banner).unwrap();
    assert_eq!(&banner, b"SSH-");
    forward.stop();
    session.close();

    let destination = Server::start(&tools, &[]);
    target.hops.push(destination.hop("destination", "k2"));
    let vault = vault.with_key("k2", &destination.key.private_text);
    let policy = TestPolicy::trusting();
    let jumped = engine.connect(&target, &*policy, &vault).unwrap();
    let result = jumped.exec("echo $SSH_CONNECTION", wait, 1024).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&result.stdout)
            .split_whitespace()
            .last()
            .unwrap()
            .parse::<u16>()
            .unwrap(),
        destination.sshd.port,
    );
    let keys: Vec<_> = policy.seen().into_iter().map(|(_, key)| key).collect();
    assert_eq!(keys, [server.host_key(), destination.host_key()]);
    jumped.close();
    agent.assert_closed();
}
