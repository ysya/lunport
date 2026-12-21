//! A session owns its data channel from StartSession through TerminateSession.
//! SSH and PostgreSQL each see an in-memory stream and keep their own trust checks.
use super::{
    forget_identities, run, socket, validate_target, verified_config, verify, worker, INVALID_DATA,
    REQUEST_LIMIT,
};
use aws_credential_types::provider::ProvideCredentials;
use aws_sdk_ssm::{config::retry::RetryConfig, Client};
use std::{
    io::{self, Cursor},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{
        join, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, DuplexStream,
        ReadBuf,
    },
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

const NO_SSH: &str =
    "No SSH identification received through Session Manager. Check the SSM agent and SSH port.";
const CLEANUP: &str = "Could not confirm the end of the AWS session. Check Session Manager and ssm:TerminateSession permission.";

// Dropping the sender also cancels the channel. The task stays on the shared
// runtime so it can terminate a session returned after the caller went away.
pub(crate) struct Guard {
    stop: oneshot::Sender<()>,
    job: JoinHandle<Result<(), String>>,
}

impl Guard {
    async fn close(self) -> Result<(), String> {
        let _ = self.stop.send(());
        self.job.await.map_err(|_| CLEANUP)?
    }
}

pub fn probe(
    profile: &str,
    account_id: &str,
    region: &str,
    instance: &str,
    port: u16,
) -> Result<(), String> {
    let _permit = crate::connection_probe::CHECKS
        .try_acquire()
        .map_err(|_| crate::connection_probe::BUSY)?;
    // A check shows what the profile allows now, not a moment ago.
    forget_identities();
    run(REQUEST_LIMIT * 2, async {
        let (_stream, guard) = open(profile, account_id, region, instance, port, &|| false).await?;
        guard.close().await
    })
}

pub(crate) async fn open(
    profile: &str,
    account_id: &str,
    region: &str,
    instance: &str,
    port: u16,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(impl AsyncRead + AsyncWrite + Unpin + Send + 'static, Guard), String> {
    let (stream, guard) =
        start(profile, account_id, region, instance, port, None, cancelled).await?;
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let line = timeout(REQUEST_LIMIT, identification(&mut reader))
        .await
        .map_err(|_| "Session Manager timed out waiting for SSH.")?;
    let Some(banner) = line else {
        guard.close().await?;
        return Err(NO_SSH.into());
    };
    Ok((join(Cursor::new(banner).chain(reader), writer), guard))
}

pub(crate) async fn open_remote(
    profile: &str,
    account_id: &str,
    region: &str,
    instance: &str,
    host: &str,
    port: u16,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, String> {
    crate::aws::validate_rds_endpoint(region, host)?;
    let (stream, guard) = start(
        profile,
        account_id,
        region,
        instance,
        port,
        Some(host),
        &|| false,
    )
    .await?;
    Ok(Forwarded {
        stream,
        _guard: guard,
    })
}

// A database client owns only its stream. Dropping it must also cancel the
// worker, including when WebSocket writes are stalled.
struct Forwarded {
    stream: DuplexStream,
    _guard: Guard,
}

impl AsyncRead for Forwarded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Forwarded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn start(
    profile: &str,
    account_id: &str,
    region: &str,
    instance: &str,
    port: u16,
    host: Option<&str>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(DuplexStream, Guard), String> {
    validate_target(account_id, region, instance)?;
    if port == 0 {
        return Err("Enter a port between 1 and 65535.".into());
    }
    let (config, owner) = verified_config(profile, region, account_id).await?;
    let profile = profile.to_owned();
    if cancelled() {
        return Err("AWS connection cancelled.".into());
    }
    // StartSession has no idempotency token. Do not create a second session
    // when AWS accepts the first request but its response is lost.
    let service = Client::from_conf(
        aws_sdk_ssm::config::Builder::from(&config)
            .retry_config(RetryConfig::disabled())
            .build(),
    );
    let start = service
        .start_session()
        .target(instance)
        .parameters("portNumber", vec![port.to_string()]);
    let (start, remote, ready, failed) = if let Some(host) = host {
        let (remote, ready) = lunport_ssm::Remote::new(host, port);
        (
            start.document_name("AWS-StartPortForwardingSessionToRemoteHost")
                .parameters("host", vec![host.to_owned()]),
            Some(remote),
            Some(ready),
            "Could not start remote port forwarding. Check the managed instance and ssm:StartSession permission for AWS-StartPortForwardingSessionToRemoteHost.",
        )
    } else {
        (
            start.document_name("AWS-StartSSHSession"),
            None,
            None,
            "Could not start the SSH session. Check the managed instance and ssm:StartSession permission for AWS-StartSSHSession.",
        )
    };
    let (stream, local) = tokio::io::duplex(64 * 1024);
    let (stop, mut stopped) = oneshot::channel();
    #[cfg(test)]
    let peer = super::tests::fixture_peer();
    let job = worker()?.spawn(async move {
        if !matches!(stopped.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return Ok(());
        }
        let response = timeout(REQUEST_LIMIT, start.send())
            .await
            .map_err(|_| "Session Manager timed out starting the session.")?
            .map_err(|_| {
                forget_identities();
                failed
            })?;
        let id = response
            .session_id
            .filter(|s| !s.is_empty())
            .ok_or(INVALID_DATA)?;
        let channel = async {
            let token = Zeroizing::new(response.token_value.ok_or(INVALID_DATA)?);
            let url = Zeroizing::new(response.stream_url.ok_or(INVALID_DATA)?);
            let request = socket::request(&config, &url, &id).await?;
            let socket = socket::connect(
                request,
                #[cfg(test)]
                peer,
            )
            .await?;
            lunport_ssm::pump(socket, &token, local, remote).await
        };
        let result = tokio::select! {
            biased;
            _ = &mut stopped => Ok(()),
            result = channel => result,
        };
        let cleanup = timeout(
            Duration::from_secs(8),
            terminate(&config, &owner, &profile, &id),
        )
        .await;
        if !matches!(cleanup, Ok(Ok(()))) {
            // Established sessions release their guard without awaiting cleanup.
            eprintln!("[aws] {CLEANUP}");
            return result.and(Err(CLEANUP.to_owned()));
        }
        result
    });
    let guard = Guard { stop, job };
    if let Some(ready) = ready {
        // Wait for the agent to accept our stream. PostgreSQL sends first.
        if timeout(REQUEST_LIMIT, ready)
            .await
            .map_err(|_| "Session Manager timed out opening the remote port.")?
            .is_err()
        {
            guard.close().await?;
            return Err("Session Manager closed before opening the remote port.".into());
        }
    }
    Ok((stream, guard))
}

// A long connection can outlive the temporary keys used to start it.
// Refresh only the original profile and confirm the same principal before
// sending the session ID. Never trigger an interactive sign-in on disconnect.
pub(super) async fn terminate(
    config: &aws_config::SdkConfig,
    owner: &super::Identity,
    profile: &str,
    id: &str,
) -> Result<(), String> {
    let keys = config
        .credentials_provider()
        .ok_or(CLEANUP)?
        .provide_credentials()
        .await
        .map_err(|_| CLEANUP)?;
    let refresh = keys
        .expiry()
        .is_some_and(|expiry| expiry <= std::time::SystemTime::now() + Duration::from_secs(8));
    let renewed;
    let config = if refresh {
        let region = config.region().ok_or(CLEANUP)?.as_ref();
        let (next, current) = verify(
            profile,
            region,
            &owner.account_id,
            crate::secrets::get_noninteractive,
        )
        .await?;
        if current.arn != owner.arn {
            return Err(CLEANUP.into());
        }
        renewed = next;
        &renewed
    } else {
        config
    };
    Client::new(config)
        .terminate_session()
        .session_id(id)
        .send()
        .await
        .map_err(|_| CLEANUP)?;
    Ok(())
}

// Skip bounded pre-identification lines per RFC 4253. Replay the identification
// and any read-ahead bytes to russh without exposing a local listening port.
async fn identification(reader: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> Option<Vec<u8>> {
    let mut lines = reader.take(8192);
    let mut line = Vec::new();
    while lines.limit() > 0 {
        line.clear();
        if lines.read_until(b'\n', &mut line).await.ok()? == 0 {
            break;
        }
        if line.starts_with(b"SSH-") {
            let software = line
                .strip_prefix(b"SSH-2.0-")
                .or_else(|| line.strip_prefix(b"SSH-1.99-"))?;
            return (line.len() <= 255
                && line.ends_with(b"\n")
                && !line.contains(&0)
                && software.first()?.is_ascii_graphic())
            .then_some(line);
        }
    }
    None
}
