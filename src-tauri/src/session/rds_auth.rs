//! Authenticate the upstream side of a local port after RDS endpoint verification.
//! Only a fresh AuthenticationOk or a local error may reach the app. Challenges,
//! proofs, IAM tokens and server diagnostics belong to the upstream exchange.

use super::{
    database_ports::BoxStream,
    pgwire::{error_response, ServerAuth},
};
use bytes::BytesMut;
use postgres_protocol::{
    authentication::{
        md5_hash,
        sasl::{ChannelBinding, ScramSha256, SCRAM_SHA_256},
    },
    message::{
        backend::{AuthenticationSaslBody, Header, Message},
        frontend,
    },
};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_postgres::fallible_iterator::FallibleIterator;
use zeroize::Zeroizing;

const AUTH_OK: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
const REFUSED: &str = "Amazon RDS refused the database sign-in.";

// What the app is told. A refused sign-in is never 28P01, which would name the
// port's own password. Any other code is the server's, so that an app can wait
// and retry, but the words are ours.
fn answer(code: Option<&str>, refused: &str) -> Vec<u8> {
    match code {
        Some(code) if code.starts_with("28") => error_response("28000", refused),
        Some("53300") => error_response(
            "53300",
            "Amazon RDS has no free connections. Close some and try again.",
        ),
        Some("57P03") => error_response(
            "57P03",
            "Amazon RDS is not accepting connections yet. Try again in a moment.",
        ),
        Some(code) => error_response(
            code,
            &format!("Amazon RDS refused the connection (SQLSTATE {code})."),
        ),
        None => error_response("08004", "Amazon RDS refused the connection."),
    }
}

pub(super) async fn authenticate(
    server: &mut BoxStream,
    user: &str,
    password: &str,
    refused: Option<&str>,
) -> io::Result<(ServerAuth, Vec<u8>)> {
    let error = match exchange(server, user, password).await {
        Ok(()) => return Ok((ServerAuth::Ok, AUTH_OK.to_vec())),
        Err(error) => error,
    };
    if let Some(Refused(code)) = error.get_ref().and_then(|e| e.downcast_ref()) {
        let bytes = answer(code.as_deref(), refused.unwrap_or(REFUSED));
        let sqlstate = code.clone();
        return Ok((ServerAuth::Error { sqlstate }, bytes));
    }
    // The port can include the error in its reply. Even SCRAM errors may contain server-supplied text.
    Err(io::Error::new(
        error.kind(),
        "Could not complete the Amazon RDS sign-in.",
    ))
}

/// The server's ErrorResponse, reduced to its SQLSTATE.
#[derive(Debug, thiserror::Error)]
#[error("The server refused the connection.")]
struct Refused(Option<String>);

fn sqlstate(value: &[u8]) -> Option<String> {
    let valid = value.len() == 5
        && value
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase());
    valid.then(|| String::from_utf8_lossy(value).into_owned())
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

// Read exactly one frame. After AuthenticationOk the relay still needs all startup and session messages.
async fn receive(server: &mut BoxStream) -> io::Result<Message> {
    let mut header = [0; 5];
    server.read_exact(&mut header).await?;
    let len = Header::parse(&header)?.ok_or_else(invalid)?.len() as usize;
    if len > 65_536 {
        return Err(invalid());
    }
    let mut frame = BytesMut::zeroed(len + 1);
    frame[..5].copy_from_slice(&header);
    server.read_exact(&mut frame[5..]).await?;
    match Message::parse(&mut frame)?.ok_or_else(invalid)? {
        Message::ErrorResponse(response) => {
            let mut fields = response.fields();
            let mut code = None;
            while let Some(field) = fields.next()? {
                if field.type_() == b'C' {
                    code = sqlstate(field.value_bytes());
                }
            }
            Err(io::Error::other(Refused(code)))
        }
        message => Ok(message),
    }
}

async fn send(server: &mut BoxStream, frame: BytesMut) -> io::Result<()> {
    let bytes = Zeroizing::new(Vec::from(frame));
    server.write_all(&bytes).await?;
    server.flush().await
}

async fn send_password(server: &mut BoxStream, password: &str) -> io::Result<()> {
    // IAM tokens can be longer than the password accepted from the local app.
    let mut frame = BytesMut::with_capacity(password.len() + 6);
    frontend::password_message(password.as_bytes(), &mut frame)?;
    send(server, frame).await
}

async fn exchange(server: &mut BoxStream, user: &str, password: &str) -> io::Result<()> {
    match receive(server).await? {
        Message::AuthenticationOk => return Ok(()),
        Message::AuthenticationCleartextPassword => send_password(server, password).await?,
        Message::AuthenticationMd5Password(request) => {
            let hash = Zeroizing::new(md5_hash(
                user.as_bytes(),
                password.as_bytes(),
                request.salt(),
            ));
            send_password(server, &hash).await?;
        }
        Message::AuthenticationSasl(request) => scram(server, password, request).await?,
        _ => return Err(invalid()),
    }
    match receive(server).await? {
        Message::AuthenticationOk => Ok(()),
        _ => Err(invalid()),
    }
}

async fn scram(
    server: &mut BoxStream,
    password: &str,
    request: AuthenticationSaslBody,
) -> io::Result<()> {
    let mut mechanisms = request.mechanisms();
    let mut available = false;
    while let Some(mechanism) = mechanisms.next()? {
        available |= mechanism == SCRAM_SHA_256;
    }
    if !available {
        return Err(invalid());
    }
    let mut scram = ScramSha256::new(password.as_bytes(), ChannelBinding::unsupported());
    let mut initial = BytesMut::new();
    frontend::sasl_initial_response(SCRAM_SHA_256, scram.message(), &mut initial)?;
    send(server, initial).await?;
    let Message::AuthenticationSaslContinue(challenge) = receive(server).await? else {
        return Err(invalid());
    };
    // Keep the password derivation off the port's async I/O worker.
    let mut scram = tokio::task::spawn_blocking(move || {
        scram.update(challenge.data())?;
        io::Result::Ok(scram)
    })
    .await
    .map_err(|_| invalid())??;
    let mut response = BytesMut::new();
    frontend::sasl_response(scram.message(), &mut response)?;
    send(server, response).await?;
    let Message::AuthenticationSaslFinal(proof) = receive(server).await? else {
        return Err(invalid());
    };
    scram.finish(proof.data())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::pg_fake::{frame, read_frame};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use tokio::io::{duplex, DuplexStream};

    const USER: &str = "frank";
    const PASSWORD: &str = "synthetic";

    fn pair() -> (BoxStream, DuplexStream) {
        let (server, peer) = duplex(8192);
        (Box::new(server), peer)
    }

    fn challenge(code: u32, body: &[u8]) -> Vec<u8> {
        frame(b'R', &[&code.to_be_bytes()[..], body].concat())
    }

    #[tokio::test]
    async fn cleartext_token_and_md5_are_answered_only_to_the_upstream() {
        let token = "synthetic".repeat(300);
        let salt = [1, 2, 3, 4];
        let hash = md5_hash(USER.as_bytes(), PASSWORD.as_bytes(), salt);
        for (request, password, reply) in [
            (challenge(3, b""), token.as_str(), token.as_str()),
            (challenge(5, &salt), PASSWORD, hash.as_str()),
        ] {
            let (mut server, mut peer) = pair();
            let ready = frame(b'Z', b"I");
            peer.write_all(&[request, AUTH_OK.to_vec(), ready.clone()].concat())
                .await
                .unwrap();
            let answer = authenticate(&mut server, USER, password, None)
                .await
                .unwrap();
            assert_eq!(answer, (ServerAuth::Ok, AUTH_OK.to_vec()));
            assert_eq!(
                read_frame(&mut peer).await,
                (b'p', format!("{reply}\0").into_bytes())
            );
            let mut remaining = vec![0; ready.len()];
            server.read_exact(&mut remaining).await.unwrap();
            assert_eq!(remaining, ready);
        }
    }

    #[tokio::test]
    async fn errors_never_relay_upstream_detail_or_a_password_challenge() {
        let (mut server, mut peer) = pair();
        peer.write_all(&[challenge(3, b""), error_response("28P01", PASSWORD)].concat())
            .await
            .unwrap();
        let (auth, bytes) = authenticate(&mut server, USER, PASSWORD, None)
            .await
            .unwrap();
        assert_eq!(
            auth,
            ServerAuth::Error {
                sqlstate: Some("28P01".into())
            }
        );
        assert_eq!(bytes, error_response("28000", REFUSED));
        for input in [
            challenge(10, b"SCRAM-SHA-256-PLUS\0\0"),
            challenge(11, PASSWORD.as_bytes()),
            challenge(5, b""),
            [challenge(3, b""), challenge(3, b"")].concat(),
            vec![b'R', 0, 1, 0, 1],
        ] {
            let (mut server, mut peer) = pair();
            peer.write_all(&input).await.unwrap();
            peer.shutdown().await.unwrap();
            let error = authenticate(&mut server, USER, PASSWORD, None)
                .await
                .unwrap_err();
            assert!(!error.to_string().contains(PASSWORD));
        }
    }

    #[tokio::test]
    async fn only_a_refused_sign_in_is_reported_as_one() {
        const HINT: &str = "Check the IAM policy.";
        for (code, shown, sentence) in [
            ("28000", "28000", HINT),
            ("28P01", "28000", HINT),
            (
                "53300",
                "53300",
                "Amazon RDS has no free connections. Close some and try again.",
            ),
            (
                "57P03",
                "57P03",
                "Amazon RDS is not accepting connections yet. Try again in a moment.",
            ),
            (
                "3D000",
                "3D000",
                "Amazon RDS refused the connection (SQLSTATE 3D000).",
            ),
            ("a\r\nb", "08004", "Amazon RDS refused the connection."),
        ] {
            let (mut server, mut peer) = pair();
            peer.write_all(&error_response(code, PASSWORD))
                .await
                .unwrap();
            let (auth, bytes) = authenticate(&mut server, USER, PASSWORD, Some(HINT))
                .await
                .unwrap();
            let sqlstate = sqlstate(code.as_bytes());
            assert_eq!(auth, ServerAuth::Error { sqlstate });
            assert_eq!(bytes, error_response(shown, sentence));
        }
    }

    // Use a temporary PostgreSQL verifier to sign this connection's SCRAM transcript.
    async fn scram_peer(mut peer: DuplexStream, valid: bool) {
        let verifier = postgres_protocol::password::scram_sha_256(PASSWORD.as_bytes());
        let (_, fields) = verifier.split_once('$').unwrap();
        let (params, keys) = fields.split_once('$').unwrap();
        let (iterations, salt) = params.split_once(':').unwrap();
        let (_, key) = keys.split_once(':').unwrap();

        peer.write_all(&challenge(10, b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0"))
            .await
            .unwrap();
        let (kind, first) = read_frame(&mut peer).await;
        assert_eq!(kind, b'p');
        let data = first.strip_prefix(b"SCRAM-SHA-256\0").unwrap();
        assert_eq!(
            u32::from_be_bytes(data[..4].try_into().unwrap()) as usize,
            data.len() - 4
        );
        let bare = std::str::from_utf8(&data[4..])
            .unwrap()
            .strip_prefix("n,,")
            .unwrap();
        let nonce = bare.strip_prefix("n=,r=").unwrap();
        let response = format!("r={nonce}server,s={salt},i={iterations}");
        peer.write_all(&challenge(11, response.as_bytes()))
            .await
            .unwrap();

        let (kind, last) = read_frame(&mut peer).await;
        assert_eq!(kind, b'p');
        let (without_proof, _) = std::str::from_utf8(&last)
            .unwrap()
            .split_once(",p=")
            .unwrap();
        let mut signature = Hmac::<Sha256>::new_from_slice(&STANDARD.decode(key).unwrap()).unwrap();
        signature.update(format!("{bare},{response},{without_proof}").as_bytes());
        let mut proof = signature.finalize().into_bytes();
        if !valid {
            proof[0] ^= 1;
        }
        let final_message = challenge(12, format!("v={}", STANDARD.encode(proof)).as_bytes());
        peer.write_all(&[final_message, AUTH_OK.to_vec()].concat())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn scram_verifies_the_server_proof_before_accepting_authentication_ok() {
        for valid in [true, false] {
            let (mut server, peer) = pair();
            let upstream = tokio::spawn(scram_peer(peer, valid));
            let result = authenticate(&mut server, USER, PASSWORD, None).await;
            drop(server);
            upstream.await.unwrap();
            if valid {
                assert_eq!(result.unwrap(), (ServerAuth::Ok, AUTH_OK.to_vec()));
            } else {
                assert!(result.is_err());
            }
        }
    }
}
