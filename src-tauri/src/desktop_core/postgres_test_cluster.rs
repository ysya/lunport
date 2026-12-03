//! Disposable PostgreSQL fixture shared by the native SQL integration tests.
use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

// Own the server process and its ephemeral cluster even when an assertion fails.
pub(super) struct Cluster {
    pub(super) port: u16,
    pub(super) password: String,
    child: Child,
    directory: tempfile::TempDir,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.directory.path().join("data"))
            .args(["-m", "immediate", "-w", "stop"])
            .stdout(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Cluster {
    pub(super) async fn start() -> Self {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let data = root.join("data");
        let password = getrandom::u64().unwrap().to_string();
        let password_file = root.join("pw");
        std::fs::write(&password_file, &password).unwrap();
        assert!(Command::new("initdb")
            .arg("-D")
            .arg(&data)
            .args([
                "-U",
                "app",
                "-A",
                "scram-sha-256",
                "--no-locale",
                "--pwfile"
            ])
            .arg(&password_file)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success());
        let port_arg = port.to_string();
        let child = Command::new("postgres")
            .arg("-D")
            .arg(&data)
            .args(["-h", "127.0.0.1", "-p", &port_arg, "-k"])
            .arg(root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let socket = PathBuf::from(root);
        let mut cluster = Cluster {
            child,
            directory,
            port,
            password,
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                assert!(
                    cluster.child.try_wait().unwrap().is_none(),
                    "isolated PostgreSQL stopped during startup"
                );
                if Command::new("pg_isready")
                    .arg("-h")
                    .arg(&socket)
                    .args(["-p", &port_arg, "-U", "app", "-d", "postgres"])
                    .stdout(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

        cluster
    }
}
