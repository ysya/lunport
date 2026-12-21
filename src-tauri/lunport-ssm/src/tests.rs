use super::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::Role;
use uuid::Uuid;

mod remote;

type Server = WebSocketStream<DuplexStream>;
type Task = JoinHandle<Result<(), String>>;
const TOKEN: &str = "synthetic-session";
const REQUEST: &[u8] = br#"{"AgentVersion":"3.0.0.0","RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Port","Properties":{"portNumber":"22"}}}]}"#;

async fn start(local_capacity: usize) -> (Server, DuplexStream, Task) {
    start_port(local_capacity, None).await
}

async fn start_port(local_capacity: usize, remote: Option<Remote>) -> (Server, DuplexStream, Task) {
    let (client, server) = io::duplex(512 * 1024);
    let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
    let (ssh, local) = io::duplex(local_capacity);
    let task = tokio::spawn(pump(client, TOKEN, local, remote));
    let Message::Text(text) = server.next().await.unwrap().unwrap() else {
        panic!()
    };
    let open: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(open.as_object().unwrap().len(), 5);
    assert_eq!(open["MessageSchemaVersion"], "1.0");
    assert_eq!(open["ClientVersion"], "1.3.0.0");
    assert_eq!(open["TokenValue"], TOKEN);
    assert_ne!(open["RequestId"], open["ClientId"]);
    for key in ["RequestId", "ClientId"] {
        assert_eq!(
            Uuid::parse_str(open[key].as_str().unwrap())
                .unwrap()
                .get_version_num(),
            4
        );
    }
    (server, ssh, task)
}

async fn next(server: &mut Server) -> Bytes {
    let Message::Binary(data) = server.next().await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(&data[0..4], &116u32.to_be_bytes());
    assert_eq!(&data[36..40], &1u32.to_be_bytes());
    assert_eq!(&data[116..120], &((data.len() - 120) as u32).to_be_bytes());
    assert_eq!(Sha256::digest(&data[120..])[..], data[80..112]);
    data
}

fn output(seq: u64, kind: u32, data: &[u8]) -> Message {
    Message::Binary(wire::encode("output_stream_data", seq, kind, data))
}

async fn ack(server: &mut Server, frame: &[u8]) {
    let payload = json!({
        "AcknowledgedMessageType":"input_stream_data",
        "AcknowledgedMessageId": wire::message_id(frame).to_string(),
        "AcknowledgedMessageSequenceNumber": u64::from_be_bytes(frame[48..56].try_into().unwrap()),
        "IsSequentialMessage":true
    });
    let data = wire::encode("acknowledge", 0, 0, payload.to_string().as_bytes());
    server.send(Message::Binary(data)).await.unwrap();
}

async fn expect_ack(server: &mut Server, seq: u64) -> Value {
    let frame = next(server).await;
    assert_eq!(&frame[4..36], b"acknowledge                     ");
    assert_eq!(&frame[48..56], &0u64.to_be_bytes());
    assert_eq!(&frame[56..64], &3u64.to_be_bytes());
    assert_eq!(&frame[112..116], &0u32.to_be_bytes());
    let payload: Value = serde_json::from_slice(&frame[120..]).unwrap();
    assert_eq!(payload["AcknowledgedMessageType"], "output_stream_data");
    assert_eq!(payload["AcknowledgedMessageSequenceNumber"], seq);
    assert_eq!(payload["IsSequentialMessage"], true);
    payload
}

#[tokio::test(start_paused = true)]
async fn waits_for_port_negotiation_and_preserves_binary_input() {
    let (mut server, mut ssh, task) = start(1024).await;
    ssh.write_all(b"SSH-2.0-client\r\n").await.unwrap();
    server
        .send(Message::text("start_publication"))
        .await
        .unwrap();
    server.send(output(0, 5, REQUEST)).await.unwrap();
    expect_ack(&mut server, 0).await;
    let response = next(&mut server).await;
    assert_eq!(&response[4..36], b"input_stream_data               ");
    assert_eq!(&response[48..64], &[0; 16]);
    assert_eq!(&response[112..116], &6u32.to_be_bytes());
    let json: Value = serde_json::from_slice(&response[120..]).unwrap();
    assert_eq!(json["ClientVersion"], "1.3.0.0");
    assert_eq!(
        json["ProcessedClientActions"][0]["ActionType"],
        "SessionType"
    );
    assert_eq!(json["ProcessedClientActions"][0]["ActionStatus"], 1);
    ack(&mut server, &response).await;
    assert!(timeout(RETRY, server.next()).await.is_err());

    server
        .send(output(
            1,
            7,
            br#"{"HandshakeTimeToComplete":42,"CustomerMessage":"ignored"}"#,
        ))
        .await
        .unwrap();
    expect_ack(&mut server, 1).await;
    for (seq, bytes) in [
        (1u64, b"SSH-2.0-client\r\n".as_slice()),
        (2, b"\n"),
        (3, b"\0\xff\r\n"),
    ] {
        if seq > 1 {
            ssh.write_all(bytes).await.unwrap();
        }
        let frame = next(&mut server).await;
        assert_eq!(&frame[48..56], &seq.to_be_bytes());
        assert_eq!(&frame[112..116], &1u32.to_be_bytes());
        assert_eq!(&frame[120..], bytes);
        ack(&mut server, &frame).await;
    }
    server
        .send(output(2, 1, b"SSH-2.0-agent\r\n"))
        .await
        .unwrap();
    expect_ack(&mut server, 2).await;
    server.send(Message::text("channel_closed")).await.unwrap();
    let mut received = Vec::new();
    ssh.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"SSH-2.0-agent\r\n");
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn reorders_agent_output_once_and_acknowledges_the_wire_uuid() {
    let (mut server, mut ssh, task) = start(1).await;
    let mut frame = wire::encode("output_stream_data", 1, 1, b"cd").to_vec();
    frame[64..80].copy_from_slice(&[8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7]);
    for _ in 0..2 {
        server.send(Message::binary(frame.clone())).await.unwrap();
        let body = expect_ack(&mut server, 1).await;
        assert_eq!(
            body["AcknowledgedMessageId"],
            "00010203-0405-0607-0809-0a0b0c0d0e0f"
        );
    }
    server.send(output(0, 1, b"ab")).await.unwrap();
    expect_ack(&mut server, 0).await;
    server.send(Message::binary(frame)).await.unwrap();
    expect_ack(&mut server, 1).await;
    // A full local receive buffer must not block sending.
    ssh.write_all(&[255]).await.unwrap();
    let input = next(&mut server).await;
    assert_eq!(&input[48..56], &0u64.to_be_bytes());
    assert_eq!(&input[120..], &[255]);
    ack(&mut server, &input).await;
    server
        .send(Message::binary(wire::encode("channel_closed", 0, 0, b"{}")))
        .await
        .unwrap();
    let mut received = Vec::new();
    ssh.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"abcd");
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn pauses_publication_and_retries_the_exact_unacknowledged_frame() {
    let (mut server, mut ssh, task) = start(64).await;
    server
        .send(Message::text("pause_publication"))
        .await
        .unwrap();
    server.send(output(0, 1, b"banner")).await.unwrap();
    expect_ack(&mut server, 0).await;
    ssh.write_all(b"client").await.unwrap();
    assert!(timeout(RETRY * 2, server.next()).await.is_err());
    server
        .send(Message::binary(wire::encode(
            "start_publication",
            0,
            0,
            b"",
        )))
        .await
        .unwrap();
    let frame = next(&mut server).await;
    assert_eq!(next(&mut server).await, frame);
    ack(&mut server, &frame).await;
    assert!(timeout(RETRY * 2, server.next()).await.is_err());
    drop(ssh);
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn saturates_the_send_window_then_recovers_on_ack() {
    let (mut server, mut ssh, task) = start(1024 * (WINDOW + 1)).await;
    server.send(output(0, 1, b"banner")).await.unwrap();
    expect_ack(&mut server, 0).await;
    ssh.write_all(&vec![3; 1024 * (WINDOW + 1)]).await.unwrap();
    let first = next(&mut server).await;
    for seq in 1..WINDOW as u64 {
        let frame = next(&mut server).await;
        assert_eq!(frame[48..56], seq.to_be_bytes());
        if seq == 1 {
            ack(&mut server, &frame).await;
        }
    }
    assert!(timeout(RETRY / 2, server.next()).await.is_err());
    ack(&mut server, &first).await;
    assert_eq!(
        next(&mut server).await[48..56],
        (WINDOW as u64).to_be_bytes()
    );
    // The peer still answers pings, but never acknowledges the last frame.
    while let Some(Ok(_)) = server.next().await {}
    assert_eq!(
        task.await.unwrap().unwrap_err(),
        "SSM acknowledgement timed out."
    );
}

#[tokio::test(start_paused = true)]
async fn a_missing_handshake_has_a_deadline() {
    let (_server, _ssh, task) = start(1).await;
    assert_eq!(task.await.unwrap().unwrap_err(), STALLED);
}

#[tokio::test(start_paused = true)]
async fn a_reader_paused_with_a_full_buffer_gets_every_byte_later() {
    const FRAMES: u64 = WINDOW as u64 * 2;
    let (mut server, mut ssh, task) = start(1).await;
    server.send(output(0, 1, b"SSH")).await.unwrap();
    expect_ack(&mut server, 0).await;
    ssh.write_all(b"request").await.unwrap();
    let request = next(&mut server).await;
    // The acknowledgement waits behind output that nobody reads yet.
    for seq in 1..FRAMES {
        server
            .send(output(seq, 1, &seq.to_be_bytes()))
            .await
            .unwrap();
    }
    ack(&mut server, &request).await;
    time::sleep(ACKNOWLEDGE * 3).await;
    assert!(!task.is_finished());

    let peer = tokio::spawn(async move { while let Some(Ok(_)) = server.next().await {} });
    let mut expected = b"SSH".to_vec();
    expected.extend((1..FRAMES).flat_map(u64::to_be_bytes));
    let mut received = vec![0; expected.len()];
    ssh.read_exact(&mut received).await.unwrap();
    assert_eq!(received, expected);
    time::sleep(TIMEOUT * 2).await;
    assert!(!task.is_finished());
    drop(ssh);
    task.await.unwrap().unwrap();
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_closed_channel_waits_for_a_paused_reader_but_not_a_closed_one() {
    for resumes in [true, false] {
        let (mut server, mut ssh, task) = start(1).await;
        server.send(output(0, 1, b"last bytes")).await.unwrap();
        expect_ack(&mut server, 0).await;
        server.send(Message::text("channel_closed")).await.unwrap();
        time::sleep(ACKNOWLEDGE).await;
        assert!(!task.is_finished());
        if resumes {
            let mut received = Vec::new();
            ssh.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"last bytes");
            task.await.unwrap().unwrap();
        } else {
            drop(ssh);
            assert_eq!(task.await.unwrap().unwrap_err(), LOCAL);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_busy_remote_may_acknowledge_input_late() {
    let (mut server, mut ssh, task) = start(64).await;
    server.send(output(0, 1, b"banner")).await.unwrap();
    expect_ack(&mut server, 0).await;
    ssh.write_all(b"input").await.unwrap();
    let frame = next(&mut server).await;
    // Reading the socket answers pings, as a live service does.
    let waited = Instant::now();
    while waited.elapsed() < ACKNOWLEDGE / 2 {
        if let Message::Binary(again) = server.next().await.unwrap().unwrap() {
            assert_eq!(again, frame);
        }
    }
    ack(&mut server, &frame).await;
    ssh.write_all(b"more").await.unwrap();
    loop {
        if let Message::Binary(data) = server.next().await.unwrap().unwrap() {
            if data != frame {
                assert_eq!(&data[120..], b"more");
                break;
            }
        }
    }
    drop(ssh);
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn output_too_far_ahead_is_left_for_the_agent_to_repeat() {
    let (mut server, mut ssh, task) = start(64).await;
    let far = REORDER as u64;
    server.send(output(far, 1, b"far")).await.unwrap();
    server.send(output(0, 1, b"a")).await.unwrap();
    // Only the frame that was kept is acknowledged.
    expect_ack(&mut server, 0).await;
    for seq in 1..far {
        server.send(output(seq, 1, b"")).await.unwrap();
        expect_ack(&mut server, seq).await;
    }
    server.send(output(far, 1, b"far")).await.unwrap();
    expect_ack(&mut server, far).await;
    let mut received = [0; 4];
    ssh.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"afar");
    drop(ssh);
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn rejects_conflicting_negotiation_without_echoing_peer_data() {
    for invalid in [
        REQUEST[..9].to_vec(),
        br#"{"RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Standard_Stream"}}]}"#.to_vec(),
        br#"{"RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Port","Properties":{"type":"LocalPortForwarding"}}}]}"#.to_vec(),
        br#"{"RequestedClientActions":[{"ActionType":"KMSEncryption","ActionParameters":"synthetic-session"}]}"#.to_vec()
    ] {
        let (mut server, _ssh, task) = start(16).await;
        server.send(output(0, 5, &invalid)).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert!(!err.contains(TOKEN));
    }
}

#[tokio::test(start_paused = true)]
async fn rejects_a_sequence_gap_or_corrupt_payload() {
    let (mut server, _ssh, task) = start(16).await;
    server.send(output(0, 1, b"banner")).await.unwrap();
    server
        .send(output(2, 1, b"missing predecessor"))
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap_err(), STALLED);

    let mut data = wire::encode("output_stream_data", 0, 1, b"bytes").to_vec();
    for len in 0..data.len() {
        assert!(wire::decode(Bytes::copy_from_slice(&data[..len])).is_err());
    }
    data[120] ^= 1;
    assert!(wire::decode(data.into()).is_err());
}

#[tokio::test(start_paused = true)]
async fn rejects_an_ack_for_another_message_with_the_same_sequence() {
    let (mut server, mut ssh, task) = start(64).await;
    server.send(output(0, 1, b"banner")).await.unwrap();
    expect_ack(&mut server, 0).await;
    ssh.write_all(b"input").await.unwrap();
    let mut sent = next(&mut server).await.to_vec();
    sent[64] ^= 1;
    ack(&mut server, &sent).await;
    assert_eq!(task.await.unwrap().unwrap_err(), wire::INVALID);
}

#[tokio::test(start_paused = true)]
async fn rejects_output_before_handshake_completion() {
    let (mut server, mut ssh, task) = start(64).await;
    server.send(output(0, 5, REQUEST)).await.unwrap();
    server.send(output(1, 1, b"early")).await.unwrap();
    assert!(task.await.unwrap().is_err());
    assert_eq!(ssh.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn exits_when_an_idle_peer_no_longer_answers_pings() {
    let (mut server, _ssh, task) = start(64).await;
    server.send(output(0, 1, b"banner")).await.unwrap();
    expect_ack(&mut server, 0).await;
    assert!(matches!(
        server.next().await.unwrap().unwrap(),
        Message::Ping(_)
    ));
    assert_eq!(task.await.unwrap().unwrap_err(), STALLED);
}

#[tokio::test(start_paused = true)]
async fn port_failure_flag_is_never_injected_into_ssh_bytes() {
    let (mut server, mut ssh, task) = start(64).await;
    server
        .send(output(0, 10, &3u32.to_be_bytes()))
        .await
        .unwrap();
    assert_eq!(
        task.await.unwrap().unwrap_err(),
        "SSM agent could not connect to the SSH port."
    );
    assert_eq!(ssh.read(&mut [0]).await.unwrap(), 0);
}
