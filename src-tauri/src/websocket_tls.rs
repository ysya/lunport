use std::sync::{Arc, OnceLock};
use tokio_tungstenite::Connector;

/// The TLS side of the relay's WebSocket, built once: rustls with its provider named (this build has both of rustls's providers,
/// reqwest's aws-lc-rs and the updater's ring, so rustls cannot choose a process default by itself and panics when asked to) and the
/// system's root certificates; there is no way to skip verification.
pub(crate) fn connector() -> Result<Connector, String> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        for certificate in loaded.certs {
            let _ = roots.add(certificate);
        }
        if roots.is_empty() {
            let why = loaded
                .errors
                .first()
                .map_or_else(|| "none were found".to_string(), |error| error.to_string());
            return Err(format!(
                "no system root certificates could be loaded ({why})"
            ));
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map(|builder| Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
        .map_err(|error| error.to_string())
    });
    config.clone().map(Connector::Rustls)
}
