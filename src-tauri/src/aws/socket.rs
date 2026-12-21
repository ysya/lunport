//! The token and any signed headers may only go to the selected regional
//! message gateway. Never include a stream URL or an SDK error in UI errors.
use super::INVALID_DATA;
use aws_config::SdkConfig;
use aws_credential_types::provider::ProvideCredentials;
use aws_sigv4::{
    http_request::{sign, SignableBody, SignableRequest, SigningSettings},
    sign::v4,
};
use std::time::SystemTime;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    tungstenite::{
        client::IntoClientRequest, handshake::client::Request, protocol::WebSocketConfig,
    },
    MaybeTlsStream, WebSocketStream,
};

const FAILED: &str = "Could not open the Session Manager data channel. Check access to the regional ssmmessages endpoint.";
const SIGNING: &str = "Could not sign the Session Manager connection. Verify the AWS profile.";

pub(super) async fn request(config: &SdkConfig, stream: &str, id: &str) -> Result<Request, String> {
    let region = config.region().ok_or(INVALID_DATA)?.as_ref();
    let url = url::Url::parse(stream).map_err(|_| INVALID_DATA)?;
    let host = url.domain().ok_or(INVALID_DATA)?;
    let suffixes = super::binding::suffixes(region);
    let private = host
        .strip_prefix("vpce-")
        .and_then(|host| host.strip_suffix(&format!(".ssmmessages.{region}.vpce.{}", suffixes[0])))
        .is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 58
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    let allowed = private
        || suffixes.iter().any(|suffix| {
            host == format!("ssmmessages.{region}.{suffix}")
                || host == format!("ssmmessages-fips.{region}.{suffix}")
        });
    if !allowed
        || id.is_empty()
        || id.len() > 96
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@_.+=,:-".contains(&b))
        || url.fragment().is_some()
        || stream.split('?').next() != Some(&format!("wss://{host}/v1/data-channel/{id}"))
        || url.path() != format!("/v1/data-channel/{id}")
    {
        return Err(INVALID_DATA.into());
    }
    let mut request = stream.into_client_request().map_err(|_| INVALID_DATA)?;
    if url
        .query_pairs()
        .any(|(key, _)| key.eq_ignore_ascii_case("X-Amz-Signature"))
    {
        return Ok(request);
    }
    let identity = config
        .credentials_provider()
        .ok_or(SIGNING)?
        .provide_credentials()
        .await
        .map_err(|_| SIGNING)?
        .into();
    let params = v4::SigningParams::builder()
        .name("ssmmessages")
        .region(region)
        .identity(&identity)
        .settings(SigningSettings::default())
        .time(SystemTime::now())
        .build()
        .map_err(|_| SIGNING)?
        .into();
    // WebSocket upgrade headers are generated per connection and are not
    // part of the service's signed, empty GET.
    let get = SignableRequest::new(
        "GET",
        stream,
        [("host", host)].into_iter(),
        SignableBody::Bytes(&[]),
    )
    .map_err(|_| SIGNING)?;
    let (instructions, _) = sign(get, &params).map_err(|_| SIGNING)?.into_parts();
    instructions.apply_to_request_http1x(&mut request);
    for name in ["authorization", "x-amz-security-token"] {
        if let Some(header) = request.headers_mut().get_mut(name) {
            header.set_sensitive(true);
        }
    }
    Ok(request)
}

pub(super) async fn connect(
    request: Request,
    #[cfg(test)] peer: Option<std::net::SocketAddr>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, String> {
    let limit = 64 * 1024 + 120;
    let limits = WebSocketConfig::default()
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit));
    #[cfg(test)]
    if let Some(addr) = peer {
        assert!(addr.ip().is_loopback());
        let tcp = TcpStream::connect(addr).await.map_err(|_| FAILED)?;
        return tokio_tungstenite::client_async_with_config(
            request,
            MaybeTlsStream::Plain(tcp),
            Some(limits),
        )
        .await
        .map(|(socket, _)| socket)
        .map_err(|_| FAILED.into());
    }
    let tls = crate::websocket_tls::connector().map_err(|_| FAILED)?;
    tokio_tungstenite::connect_async_tls_with_config(request, Some(limits), true, Some(tls))
        .await
        .map(|(socket, _)| socket)
        .map_err(|_| FAILED.into())
}
