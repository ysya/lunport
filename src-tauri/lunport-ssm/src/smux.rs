//! The forwarding agent uses smux v1. Each session here has exactly one
//! client-initiated stream, with the first odd ID used by the AWS plugin.
use tokio_tungstenite::tungstenite::Bytes;

pub const HEADER: usize = 8;
pub const SYN: [u8; HEADER] = [1, 0, 0, 0, 3, 0, 0, 0];
pub const NOP: [u8; HEADER] = [1, 3, 0, 0, 0, 0, 0, 0];
const INVALID: &str = "Invalid SSM forwarding stream.";

pub fn push_header(size: usize) -> [u8; HEADER] {
    let [lo, hi] = (size as u16).to_le_bytes();
    [1, 2, lo, hi, 3, 0, 0, 0]
}

#[derive(Default)]
pub struct Decoder {
    partial: Vec<u8>,
    pub reply_nop: bool,
}

impl Decoder {
    pub fn incomplete(&self) -> bool {
        !self.partial.is_empty()
    }

    // SSM envelopes can split either a header or a payload, or combine
    // several frames. Retain at most one incomplete 32 KiB frame.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<(Bytes, bool), &'static str> {
        self.partial.extend_from_slice(bytes);
        let mut rest = self.partial.as_slice();
        let mut data = Vec::new();
        let mut open = true;
        while rest.len() >= HEADER {
            let len = u16::from_le_bytes([rest[2], rest[3]]) as usize;
            match rest[..HEADER] {
                [1, 2, _, _, 3, 0, 0, 0] if len <= 32 * 1024 => {
                    if rest.len() < HEADER + len {
                        break;
                    }
                    data.extend_from_slice(&rest[HEADER..HEADER + len]);
                }
                // FIN ends the only stream. The same envelope may also contain
                // part or all of a connection-level keepalive after our data.
                [1, 1, 0, 0, 3, 0, 0, 0] => {
                    open = false;
                    rest = &[];
                    break;
                }
                // Older agents expect periodic traffic. Only answer agents
                // sending keepalives so current agents can enforce idle limits.
                [1, 3, 0, 0, 0, 0, 0, 0] => self.reply_nop = true,
                _ => return Err(INVALID),
            }
            rest = &rest[HEADER + len..];
        }
        self.partial.drain(..self.partial.len() - rest.len());
        Ok((data.into(), open))
    }
}

#[cfg(test)]
#[test]
fn stream_fin_delivers_the_last_data_before_a_trailing_keepalive() {
    for len in 0..=HEADER {
        let mut decoder = Decoder::default();
        let mut frame = push_header(1).to_vec();
        frame.push(42);
        frame.extend_from_slice(&[1, 1, 0, 0, 3, 0, 0, 0]);
        frame.extend_from_slice(&NOP[..len]);
        let (data, open) = decoder.receive(&frame).unwrap();
        assert_eq!(data.as_ref(), &[42]);
        assert!(!open && !decoder.incomplete());
    }
}
