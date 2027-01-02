//! Lunport's own device in a tailnet, so that hosts there need no Tailscale app on this computer. Nothing uses it yet: the tests check
//! that the library works inside Lunport.

#[cfg(test)]
mod lab_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tailscale::{Config, Device};
    use tokio::{io::AsyncReadExt, net::TcpListener, runtime::Runtime, time::timeout};

    /// For a device with new keys. It always asks for a name: without one the library sends this computer's, which may contain a person's.
    pub(super) fn device_config(control_server: url::Url) -> Config {
        Config {
            control_server_url: control_server,
            requested_hostname: Some("lunport-test".into()),
            ..Config::default()
        }
    }

    /// Has threads of its own, so the device keeps working while the test waits on another runtime.
    pub(super) fn device_runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// Lunport compiles in both of rustls's providers, so a library that names none panics on its first connection.
    #[test]
    fn the_tailscale_library_starts_tls_with_both_crypto_providers_compiled_in() {
        let runtime = device_runtime();
        let first = runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let config = device_config(format!("https://{address}").parse().unwrap());
            tokio::spawn(async move {
                // Without the device its connections end.
                let _device = Device::new(&config, None).await;
                std::future::pending::<()>().await
            });
            let first_byte = async {
                loop {
                    // A connection that ends without a byte is not the last: the library dials again.
                    let (mut stream, _) = listener.accept().await.unwrap();
                    if let Ok(byte) = stream.read_u8().await {
                        return byte;
                    }
                }
            };
            timeout(Duration::from_secs(10), first_byte).await
        });
        runtime.shutdown_background();
        let first = first.expect("the library sends something within 10 seconds");
        assert_eq!(first, 0x16, "a TLS handshake record");
    }
}
