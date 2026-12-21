//! Synthetic Session Manager agents for SSH and PostgreSQL.
//! Build envelopes independently of the client codec.
use super::*;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::Message;

pub(crate) struct Agent {
    worker: JoinHandle<()>,
    fixture: Fixture,
    start: Mock,
    end: Mock,
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Agent {
    pub(crate) fn assert_closed(&self) {
        self.fixture.identity.assert();
        self.start.assert();
        for _ in 0..200 {
            if self.end.matched() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        self.end.assert();
    }
}

pub(crate) fn agent(port: u16, sessions: usize) -> Agent {
    let mut fixture = Fixture::new();
    let start = fixture
        .start(port)
        .with_body(response(STREAM))
        .expect(sessions)
        .create();
    let end = fixture.end(sessions);
    let runtime = worker().unwrap();
    let listener = runtime
        .block_on(TcpListener::bind(("127.0.0.1", 0)))
        .unwrap();
    FIXTURE.set(Some((fixture.server.url(), listener.local_addr().unwrap())));
    let worker = runtime.spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(serve(conn, port));
        }
    });
    Agent {
        worker,
        fixture,
        start,
        end,
    }
}

fn frame(seq: u64, kind: u32, payload: &[u8]) -> Message {
    let mut data = vec![0; 120];
    data[..4].copy_from_slice(&116u32.to_be_bytes());
    let name = if kind == 0 {
        "acknowledge"
    } else {
        "output_stream_data"
    };
    data[4..4 + name.len()].copy_from_slice(name.as_bytes());
    data[39] = 1;
    data[48..56].copy_from_slice(&seq.to_be_bytes());
    data[64..72].copy_from_slice(&seq.to_be_bytes());
    data[80..112].copy_from_slice(&Sha256::digest(payload));
    data[112..116].copy_from_slice(&kind.to_be_bytes());
    data[116..120].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    data.extend_from_slice(payload);
    Message::Binary(data.into())
}

fn ack(seq: u64, data: &[u8]) -> Message {
    let id = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes(data[72..76].try_into().unwrap()),
        u16::from_be_bytes(data[76..78].try_into().unwrap()),
        u16::from_be_bytes(data[78..80].try_into().unwrap()),
        u16::from_be_bytes(data[64..66].try_into().unwrap()),
        u64::from_be_bytes(data[64..72].try_into().unwrap()) & 0xffffffffffff
    );
    frame(
        0,
        0,
        &serde_json::to_vec(&json!({
            "AcknowledgedMessageType":"input_stream_data",
            "AcknowledgedMessageSequenceNumber":seq, "AcknowledgedMessageId":id,
            "IsSequentialMessage":true
        }))
        .unwrap(),
    )
}

async fn serve(conn: TcpStream, port: u16) -> Option<()> {
    conn.set_nodelay(true).ok()?;
    let mut socket = tokio_tungstenite::accept_async(conn).await.ok()?;
    let open = socket.next().await?.ok()?.into_text().ok()?;
    let open: serde_json::Value = serde_json::from_str(&open).ok()?;
    assert_eq!(open["TokenValue"], "synthetic");
    socket.send(frame(0, 5, br#"{"RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Port","Properties":{}}}]}"#)).await.ok()?;
    let mut ssh = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let mut input = 0;
    let mut output = 2;
    let mut buf = [0; 8192];
    loop {
        tokio::select! {
            message = socket.next() => {
                let Message::Binary(data) = message?.ok()? else {continue};
                if !data[4..].starts_with(b"input_stream_data") {
                    continue;
                }
                let seq = u64::from_be_bytes(data[48..56].try_into().unwrap());
                socket.send(ack(seq, &data)).await.ok()?;
                if seq < input {
                    continue;
                }
                assert_eq!(seq, input);
                if input == 0 {
                    assert_eq!(data[115], 6);
                    socket.send(frame(1, 7, b"{}")).await.ok()?;
                } else {
                    assert_eq!(data[115], 1);
                    ssh.write_all(&data[120..]).await.ok()?;
                }
                input += 1;
            }
            n = ssh.read(&mut buf), if input > 0 => {
                let n = n.ok()?;
                if n == 0 {return Some(())}
                socket.send(frame(output, 1, &buf[..n])).await.ok()?;
                output += 1;
            }
        }
    }
}

const ENDPOINT: &str = "web-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com";
const SSL_REQUEST: &[u8] = b"\0\0\0\x08\x04\xd2\x16\x2f";

async fn serve_remote(listener: TcpListener) {
    let (conn, _) = listener.accept().await.unwrap();
    let mut socket = tokio_tungstenite::accept_async(conn).await.unwrap();
    let open = socket.next().await.unwrap().unwrap().into_text().unwrap();
    let open: serde_json::Value = serde_json::from_str(&open).unwrap();
    assert_eq!(open["TokenValue"], "synthetic");
    let request = json!({"AgentVersion":"3.3.0.0", "RequestedClientActions":[{
        "ActionType":"SessionType",
        "ActionParameters":{"SessionType":"Port","Properties":{
            "host":ENDPOINT, "type":"LocalPortForwarding", "portNumber":"5432", "localPortNumber":"0"
        }}
    }]});
    socket
        .send(frame(0, 5, request.to_string().as_bytes()))
        .await
        .unwrap();
    let mut input = 0;
    while let Some(Ok(Message::Binary(data))) = socket.next().await {
        if !data[4..].starts_with(b"input_stream_data") {
            continue;
        }
        let seq = u64::from_be_bytes(data[48..56].try_into().unwrap());
        socket.send(ack(seq, &data)).await.unwrap();
        if seq < input {
            continue;
        }
        assert_eq!(seq, input);
        match input {
            0 => {
                assert_eq!(data[115], 6);
                socket.send(frame(1, 7, b"{}")).await.unwrap();
            }
            1 => assert_eq!(&data[120..], &[1, 0, 0, 0, 3, 0, 0, 0]),
            2 => {
                assert_eq!(&data[120..128], &[1, 2, 8, 0, 3, 0, 0, 0]);
                assert_eq!(&data[128..], SSL_REQUEST);
                socket
                    .send(frame(2, 1, &[1, 2, 1, 0, 3, 0, 0, 0, b'S']))
                    .await
                    .unwrap();
            }
            _ => panic!("unexpected forwarded input"),
        }
        input += 1;
    }
    assert_eq!(input, 3);
}

#[test]
fn remote_session_forwards_postgres_first_and_terminates_on_drop() {
    let mut fixture = Fixture::checking(Some(1));
    let start = fixture
        .operation("StartSession")
        .match_body(Matcher::Json(json!({
            "Target":INSTANCE, "DocumentName":"AWS-StartPortForwardingSessionToRemoteHost",
            "Parameters":{"host":[ENDPOINT], "portNumber":["5432"]}
        })))
        .with_body(response(STREAM))
        .create();
    let end = fixture.end(1);
    worker().unwrap().block_on(async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        FIXTURE.set(Some((fixture.server.url(), listener.local_addr().unwrap())));
        let client = async {
            // The login and the tunnel of one connection share the identity check.
            rds_password(PROFILE, ACCOUNT, REGION, ENDPOINT, 5432, "frank")
                .await
                .unwrap();
            let mut stream =
                tunnel::open_remote(PROFILE, ACCOUNT, REGION, INSTANCE, ENDPOINT, 5432)
                    .await
                    .unwrap();
            stream.write_all(SSL_REQUEST).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'S');
            assert!(!end.matched_async().await);
            drop(stream);
            while !end.matched_async().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(serve_remote(listener), client);
        })
        .await
        .unwrap();
    });
    fixture.identity.assert();
    start.assert();
    end.assert();
}

#[test]
fn remote_session_rejects_invalid_routes_before_starting() {
    let mut fixture = Fixture::new();
    let start = fixture.operation("StartSession").expect(0).create();
    worker().unwrap().block_on(async {
        for (id, host, port) in [
            (INSTANCE, "other.invalid", 5432),
            (INSTANCE, ENDPOINT, 0),
            ("invalid", ENDPOINT, 5432),
        ] {
            assert!(
                tunnel::open_remote(PROFILE, ACCOUNT, REGION, id, host, port)
                    .await
                    .is_err()
            );
        }
        let result =
            tunnel::open_remote(PROFILE, "111122223333", REGION, INSTANCE, ENDPOINT, 5432).await;
        assert!(matches!(result, Err(reason) if reason == MISMATCH));
    });
    fixture.identity.assert();
    start.assert();
}
