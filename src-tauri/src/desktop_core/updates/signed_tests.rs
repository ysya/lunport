use super::*;
use std::io::Read;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::test::{mock_builder, mock_context, noop_assets};

// Public verification material for the inert payload, signed by the Tauri CLI.
const PAYLOAD: &[u8] = b"Lunport updater test payload\n";
const PUBLIC_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDYxMURFNUZBODMyNzFDRkMKUldUOEhDZUQrdVVkWWZ3amtMcmg0UmdidWVjbHoxNlo0S244VDIwdStEb3IvWWVUQkJNUm1TYWcK";
const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUOEhDZUQrdVVkWVJEWU4yN0x3TEMvVTFXVXROQ3BFcE5hOFlIYVlJaXRUbDlFN0Vrck5ldlE4TnY5T0ZkT1BPY0FFYmtrOXByM0ltaW5tcU5malY2RHU3TER3alBiMkFZPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk2MjMzNjk4CWZpbGU6ZGVza3RvcC1maXh0dXJlClBoZGUwRnB3SGQ4UEhVMTA4bm16K2U2cWJCSFB6VE5NYzhuOVVMOGFnZnhqM2M4SkZwR3RmenU0VUxIYVEzYVk3VURmNzhkSHoxOEhWSkNUZjJpeUJRPT0K";

#[test]
fn the_staged_download_is_bound_to_the_selected_version_and_signature() {
    // Cargo target caches can be symlinks. The updater intentionally refuses to run
    // from such a path on macOS, so run the very same test from the real executable.
    #[cfg(target_os = "macos")]
    {
        let path = std::env::current_exe().unwrap();
        let real = path.canonicalize().unwrap();
        if real != path {
            let status = std::process::Command::new(real).args([
                "--exact", "desktop_core::updates::signed_tests::the_staged_download_is_bound_to_the_selected_version_and_signature"
            ]).status().unwrap();
            assert!(status.success());
            return;
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let root = format!("http://{address}");
    let release = serde_json::json!({"version":"99.0.0","url":format!("{root}/payload"),"signature":SIGNATURE});
    let corrupt = Arc::new(AtomicBool::new(false));
    let modified = corrupt.clone();
    let manifest = release.to_string();
    // A check and two downloads. A changed version must fail before requesting any bytes.
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = [0; 2048];
            let n = client.read(&mut request).unwrap();
            let data = if request[..n].starts_with(b"GET /manifest ") {
                manifest.as_bytes()
            } else {
                assert!(request[..n].starts_with(b"GET /payload "));
                if modified.load(Ordering::SeqCst) {
                    b"invalid".as_slice()
                } else {
                    PAYLOAD
                }
            };
            write!(client,"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",data.len()).unwrap();
            client.write_all(data).unwrap();
        }
    });
    let mut ctx = mock_context(noop_assets());
    ctx.config_mut().plugins.0.insert("updater".into(), serde_json::json!({
        "endpoints":[format!("{root}/manifest")], "pubkey":PUBLIC_KEY, "dangerousInsecureTransportProtocol":true
    }));
    let app = mock_builder()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .build(ctx)
        .unwrap();
    let updater = app
        .updater_builder()
        .configure_client(|builder| builder.no_proxy())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    tauri::async_runtime::block_on(async {
        let update = updater.check().await.unwrap().unwrap();
        assert!(verified_download(&update, "98.0.0").await.is_err());
        assert_eq!(
            verified_download(&update, &update.version).await.unwrap(),
            PAYLOAD
        );
        corrupt.store(true, Ordering::SeqCst);
        assert!(verified_download(&update, &update.version).await.is_err());
    });
    server.join().unwrap();
}
