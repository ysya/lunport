use super::*;

const HOST: &str = "web-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com";
const SSL_REQUEST: &[u8] = b"\0\0\0\x08\x04\xd2\x16\x2f";

fn request() -> Value {
    json!({
        "AgentVersion": "3.2.0.0",
        "RequestedClientActions": [{
            "ActionType":"SessionType",
            "ActionParameters": {
                "SessionType":"Port",
                "Properties": {
                    "type":"LocalPortForwarding", "host":HOST, "portNumber":"5432",
                    "localPortNumber":"0", "localConnectionType":"tcp"
                }
            }
        }]
    })
}

async fn negotiate() -> (Server, DuplexStream, Task) {
    let (remote, mut ready) = Remote::new(HOST, 5432);
    let (mut server, local, task) = start_port(4096, Some(remote)).await;
    server
        .send(output(0, 5, request().to_string().as_bytes()))
        .await
        .unwrap();
    expect_ack(&mut server, 0).await;
    let response = next(&mut server).await;
    assert_eq!(response[115], 6);
    let body: Value = serde_json::from_slice(&response[120..]).unwrap();
    assert_eq!(body["ClientVersion"], "1.3.0.0");
    ack(&mut server, &response).await;
    server.send(output(1, 7, b"{}")).await.unwrap();
    expect_ack(&mut server, 1).await;
    let syn = next(&mut server).await;
    assert_eq!(syn[115], 1);
    assert_eq!(&syn[120..], &[1, 0, 0, 0, 3, 0, 0, 0]);
    assert!(matches!(
        ready.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(next(&mut server).await, syn);
    ack(&mut server, &syn).await;
    ready.await.unwrap();
    (server, local, task)
}

#[tokio::test(start_paused = true)]
async fn client_writes_first_and_reassembles_fragmented_and_coalesced_frames() {
    let (mut server, mut local, task) = negotiate().await;
    local.write_all(SSL_REQUEST).await.unwrap();
    let msg = next(&mut server).await;
    assert_eq!(&msg[120..128], &[1, 2, 8, 0, 3, 0, 0, 0]);
    assert_eq!(&msg[128..], SSL_REQUEST);
    ack(&mut server, &msg).await;
    let chunks: &[&[u8]] = &[
        &[1, 2, 1],
        &[0, 3, 0, 0, 0, b'S', 1, 2, 3, 0, 3, 0, 0, 0, 0xff],
        &[0x0a, 0, 1, 1, 0, 0, 3, 0, 0, 0],
    ];
    for (seq, data) in (2..).zip(chunks) {
        server.send(output(seq, 1, data)).await.unwrap();
        expect_ack(&mut server, seq).await;
    }
    let mut received = Vec::new();
    local.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"S\xff\n\0");
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn old_agent_keepalives_stay_outside_the_postgres_stream() {
    let (mut server, mut local, task) = negotiate().await;
    let noop = [1, 3, 0, 0, 0, 0, 0, 0];
    server.send(output(2, 1, &noop)).await.unwrap();
    expect_ack(&mut server, 2).await;
    let reply = next(&mut server).await;
    assert_eq!(&reply[120..], &noop);
    ack(&mut server, &reply).await;
    assert!(timeout(RETRY, local.read(&mut [0])).await.is_err());
    server
        .send(output(3, 10, &3u32.to_be_bytes()))
        .await
        .unwrap();
    assert_eq!(
        task.await.unwrap().unwrap_err(),
        "SSM agent could not connect to the remote port."
    );
    assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn rejects_another_stream_invalid_headers_or_truncated_frames() {
    for bytes in [
        [1, 2, 0, 0, 5, 0, 0, 0],
        [1, 2, 1, 128, 3, 0, 0, 0],
        [2, 2, 0, 0, 3, 0, 0, 0],
        [1, 0, 0, 0, 3, 0, 0, 0],
        [1, 1, 2, 0, 3, 0, 0, 0],
        [1, 2, 2, 0, 3, 0, 0, 0],
    ] {
        let (mut server, mut local, task) = negotiate().await;
        server.send(output(2, 1, &bytes)).await.unwrap();
        server.send(Message::text("channel_closed")).await.unwrap();
        assert!(task.await.unwrap().is_err());
        assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn cannot_switch_between_ssh_and_remote_or_redirect_the_destination() {
    let (remote, _ready) = Remote::new(HOST, 5432);
    assert!(wire::handshake(REQUEST, Some(&remote)).is_err());
    assert!(wire::handshake(request().to_string().as_bytes(), None).is_err());
    for (key, value) in [
        ("host", "other.invalid"),
        ("portNumber", "22"),
        ("type", "Standard_Stream"),
        ("localPortNumber", "5432"),
        ("localUnixSocket", "socket"),
    ] {
        let mut body = request();
        body["RequestedClientActions"][0]["ActionParameters"]["Properties"][key] = json!(value);
        assert!(wire::handshake(body.to_string().as_bytes(), Some(&remote)).is_err());
    }
    let (mut server, mut local, task) = start_port(64, Some(remote)).await;
    local.write_all(SSL_REQUEST).await.unwrap();
    server
        .send(output(0, 1, b"SSH-2.0-agent\r\n"))
        .await
        .unwrap();
    assert!(task.await.unwrap().is_err());
    assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
}

#[test]
fn requires_an_agent_that_supports_remote_hosts() {
    let (remote, _ready) = Remote::new(HOST, 5432);
    for (version, supported) in [
        ("3.1.1373.99", false),
        ("3.1.1374.0", true),
        ("3.3.0.0", true),
        ("unknown", false),
        ("", false),
    ] {
        let mut body = request();
        body["AgentVersion"] = json!(version);
        assert_eq!(
            wire::handshake(body.to_string().as_bytes(), Some(&remote)).is_ok(),
            supported
        );
    }
}
