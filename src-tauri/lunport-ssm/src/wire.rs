//! The Session Manager data channel uses a text open request, then binary envelopes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_tungstenite::tungstenite::{Bytes, Message, Utf8Bytes};
use uuid::Uuid;
use zeroize::Zeroizing;

// Session Manager wire compatibility version, independent of the app version.
const CLIENT_VERSION: &str = "1.3.0.0";
pub const OUTPUT: u32 = 1;
pub const REQUEST: u32 = 5;
pub const RESPONSE: u32 = 6;
pub const COMPLETE: u32 = 7;
pub const FLAG: u32 = 10;
pub const INPUT: &str = "input_stream_data";
pub const STREAM: &str = "output_stream_data";
pub const ACK: &str = "acknowledge";
pub const INVALID: &str = "Invalid SSM data channel message.";
const HEADER: usize = 116;
const BODY: usize = HEADER + 4;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Open<'a> {
    message_schema_version: &'static str,
    request_id: String,
    token_value: &'a str,
    client_id: String,
    client_version: &'static str,
}

pub fn open(token: &str) -> Result<Message, &'static str> {
    if token.is_empty() {
        return Err("Missing SSM session token.");
    }
    let request = Open {
        message_schema_version: "1.0",
        request_id: Uuid::new_v4().to_string(),
        token_value: token,
        client_id: Uuid::new_v4().to_string(),
        client_version: CLIENT_VERSION,
    };
    let mut data = Zeroizing::new(Vec::with_capacity(token.len() + 256));
    serde_json::to_writer(&mut *data, &request).map_err(|_| INVALID)?;
    let text = Utf8Bytes::try_from(Bytes::from_owner(data)).map_err(|_| INVALID)?;
    Ok(Message::Text(text))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Acknowledgement {
    acknowledged_message_type: String,
    acknowledged_message_id: String,
    acknowledged_message_sequence_number: u64,
    is_sequential_message: bool,
}

pub fn acknowledge(seq: u64, id: Uuid) -> Bytes {
    let payload = serde_json::to_vec(&Acknowledgement {
        acknowledged_message_type: STREAM.into(),
        acknowledged_message_id: id.to_string(),
        acknowledged_message_sequence_number: seq,
        is_sequential_message: true,
    })
    .expect("acknowledgement contains only JSON primitives");
    encode(ACK, 0, 0, &payload)
}

// Older agents can understand port forwarding but ignore a remote host.
// Require the documented remote-host minimum before opening a stream.
fn supports_remote(version: &str) -> bool {
    let mut parts = version.split('.');
    let mut numbers = [0u32; 4];
    for n in &mut numbers {
        let Some(value) = parts.next().and_then(|s| s.parse().ok()) else {
            return false;
        };
        *n = value;
    }
    parts.next().is_none() && numbers >= [3, 1, 1374, 0]
}

pub fn handshake(data: &[u8], remote: Option<&super::Remote>) -> Result<Vec<u8>, &'static str> {
    const UNSUPPORTED: &str = "SSM agent did not request the expected port stream.";
    let request: Value = serde_json::from_slice(data).map_err(|_| INVALID)?;
    let actions = request["RequestedClientActions"]
        .as_array()
        .ok_or(INVALID)?;
    if actions.iter().any(|a| a["ActionType"] == "KMSEncryption") {
        return Err("SSM KMS negotiation is unsupported for port sessions.");
    }
    let [action] = actions.as_slice() else {
        return Err(UNSUPPORTED);
    };
    let params = &action["ActionParameters"];
    let props = &params["Properties"];
    let field = |name: &str| match props.get(name) {
        None => Ok(""),
        Some(value) => value.as_str().map(str::trim).ok_or(INVALID),
    };
    if action["ActionType"] != "SessionType"
        || params["SessionType"] != "Port"
        || !(props.is_null() || props.is_object())
        || !matches!(field("localPortNumber")?, "" | "0")
        || !matches!(field("localConnectionType")?, "" | "tcp")
        || !field("localUnixSocket")?.is_empty()
    {
        return Err(UNSUPPORTED);
    }
    if let Some(target) = remote {
        if !request["AgentVersion"]
            .as_str()
            .is_some_and(supports_remote)
        {
            return Err("Remote port forwarding requires SSM Agent 3.1.1374.0 or later.");
        }
        if props["type"] != "LocalPortForwarding"
            || props["host"] != target.host
            || props["portNumber"] != target.port
        {
            return Err(UNSUPPORTED);
        }
    } else if field("type")? == "LocalPortForwarding" || !field("host")?.is_empty() {
        return Err(UNSUPPORTED);
    }
    Ok(json!({
        "ClientVersion": CLIENT_VERSION,
        "ProcessedClientActions": [{
            "ActionType": "SessionType", "ActionStatus": 1, "ActionResult": null, "Error": ""
        }],
        "Errors": null
    })
    .to_string()
    .into_bytes())
}

pub fn encode(kind: &str, seq: u64, payload_type: u32, payload: &[u8]) -> Bytes {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let flags: u64 = if kind == ACK { 3 } else { 0 };
    let id = Uuid::new_v4();
    let mut data = Vec::with_capacity(BODY + payload.len());
    data.extend_from_slice(&(HEADER as u32).to_be_bytes());
    data.extend_from_slice(kind.as_bytes());
    data.resize(36, b' ');
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&(time.as_millis() as u64).to_be_bytes());
    data.extend_from_slice(&seq.to_be_bytes());
    data.extend_from_slice(&flags.to_be_bytes());
    // The two 64-bit halves of a UUID travel least significant first.
    data.extend_from_slice(&id.as_bytes()[8..]);
    data.extend_from_slice(&id.as_bytes()[..8]);
    data.extend_from_slice(&Sha256::digest(payload));
    data.extend_from_slice(&payload_type.to_be_bytes());
    data.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    data.extend_from_slice(payload);
    data.into()
}

pub fn message_id(data: &[u8]) -> Uuid {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&data[72..80]);
    id[8..].copy_from_slice(&data[64..72]);
    Uuid::from_bytes(id)
}

pub struct Output {
    pub kind: u32,
    pub data: Bytes,
}

pub enum Event {
    Publication(bool),
    Closed,
    Ack(u64, Uuid),
    Stream(u64, Uuid, Output),
}

pub fn control(kind: &str) -> Result<Event, &'static str> {
    match kind {
        "start_publication" => Ok(Event::Publication(true)),
        "pause_publication" => Ok(Event::Publication(false)),
        "channel_closed" => Ok(Event::Closed),
        _ => Err(INVALID),
    }
}

pub fn decode(data: Bytes) -> Result<Event, &'static str> {
    if !(BODY..=BODY + 64 * 1024).contains(&data.len())
        || data[..4] != (HEADER as u32).to_be_bytes()
    {
        return Err(INVALID);
    }
    let kind = std::str::from_utf8(&data[4..36])
        .map_err(|_| INVALID)?
        .trim_end_matches([' ', '\0']);
    // Publication signals can have an otherwise empty header.
    if matches!(kind, "start_publication" | "pause_publication") {
        return control(kind);
    }
    let payload = data.slice(BODY..);
    if data[HEADER..BODY] != (payload.len() as u32).to_be_bytes()
        || (!payload.is_empty() && Sha256::digest(&payload)[..] != data[80..112])
    {
        return Err(INVALID);
    }
    match kind {
        ACK => {
            let ack: Acknowledgement = serde_json::from_slice(&payload).map_err(|_| INVALID)?;
            if ack.acknowledged_message_type != INPUT {
                return Err(INVALID);
            }
            let id = Uuid::parse_str(&ack.acknowledged_message_id).map_err(|_| INVALID)?;
            Ok(Event::Ack(ack.acknowledged_message_sequence_number, id))
        }
        STREAM if data[36..40] == 1u32.to_be_bytes() => {
            let seq = u64::from_be_bytes(data[48..56].try_into().unwrap());
            let kind = u32::from_be_bytes(data[112..116].try_into().unwrap());
            Ok(Event::Stream(
                seq,
                message_id(&data),
                Output {
                    kind,
                    data: payload,
                },
            ))
        }
        _ => control(kind),
    }
}
