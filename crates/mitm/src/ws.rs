use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

impl WsDirection {
    pub fn label(&self) -> &'static str {
        match self {
            WsDirection::ClientToServer => "C→S",
            WsDirection::ServerToClient => "S→C",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsFrame {
    pub id: u64,
    pub timestamp_ms: i64,
    pub direction: WsDirection,
    pub opcode: String,
    pub payload_preview: String,
    pub size_bytes: usize,
}

/// Incremental RFC 6455 WebSocket frame decoder for bidirectional MITM capture.
pub struct WsFrameDecoder {
    direction: WsDirection,
    buf: Vec<u8>,
    next_id: u64,
}

impl WsFrameDecoder {
    pub fn new(direction: WsDirection) -> Self {
        Self {
            direction,
            buf: Vec::new(),
            next_id: 1,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<WsFrame> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();

        loop {
            if self.buf.len() < 2 {
                break;
            }
            let b0 = self.buf[0];
            let b1 = self.buf[1];
            let opcode_num = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let mut offset = 2usize;

            let payload_len = match b1 & 0x7f {
                len @ 0..=125 => len as usize,
                126 => {
                    if self.buf.len() < 4 {
                        break;
                    }
                    offset = 4;
                    u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize
                }
                127 => {
                    if self.buf.len() < 10 {
                        break;
                    }
                    offset = 10;
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&self.buf[2..10]);
                    u64::from_be_bytes(arr) as usize
                }
                _ => unreachable!(),
            };

            let mask_key = if masked {
                if self.buf.len() < offset + 4 {
                    break;
                }
                let mk = [
                    self.buf[offset],
                    self.buf[offset + 1],
                    self.buf[offset + 2],
                    self.buf[offset + 3],
                ];
                offset += 4;
                Some(mk)
            } else {
                None
            };

            // Cap pathological frame buffering at 16 MiB.
            if payload_len > 16 * 1024 * 1024 {
                self.buf.clear();
                break;
            }

            if self.buf.len() < offset + payload_len {
                break;
            }

            let mut payload = self.buf[offset..offset + payload_len].to_vec();
            self.buf.drain(..offset + payload_len);

            if let Some(mk) = mask_key {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mk[i & 3];
                }
            }

            let opcode = match opcode_num {
                0x0 => "CONT",
                0x1 => "TEXT",
                0x2 => "BINARY",
                0x8 => "CLOSE",
                0x9 => "PING",
                0xA => "PONG",
                _ => "OTHER",
            }
            .to_string();

            let preview = format_ws_preview(opcode_num, &payload);
            let id = self.next_id;
            self.next_id += 1;

            frames.push(WsFrame {
                id,
                timestamp_ms: chrono::Utc::now().timestamp_millis(),
                direction: self.direction,
                opcode,
                payload_preview: preview,
                size_bytes: payload.len(),
            });
        }

        frames
    }
}

fn format_ws_preview(opcode: u8, payload: &[u8]) -> String {
    if payload.is_empty() {
        return String::new();
    }
    let slice = &payload[..payload.len().min(4096)];
    match opcode {
        0x1 | 0x0 | 0x9 | 0xA => match std::str::from_utf8(slice) {
            Ok(s) => s.to_string(),
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0 && slice.len() - valid <= 3 {
                    if let Ok(prefix) = std::str::from_utf8(&slice[..valid]) {
                        return prefix.to_string();
                    }
                }
                format!("<binary {} bytes>", payload.len())
            }
        },
        0x8 if payload.len() >= 2 => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let reason = std::str::from_utf8(&payload[2..]).unwrap_or("");
            if reason.is_empty() {
                format!("close({})", code)
            } else {
                format!("close({}): {}", code, reason)
            }
        }
        _ => match std::str::from_utf8(slice) {
            Ok(s) if s.chars().all(|c| !c.is_control() || c.is_whitespace()) => s.to_string(),
            _ => format!("<binary {} bytes>", payload.len()),
        },
    }
}

/// Encodes a simple RFC 6455 frame (used in unit & live integration tests).
pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(mk) = mask_key {
        out.extend_from_slice(&mk);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mk[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_masked_and_fragmented_frames() {
        let mut c2s = WsFrameDecoder::new(WsDirection::ClientToServer);
        let raw_c = encode_ws_frame(0x1, b"hello netprism", Some([0x12, 0x34, 0x56, 0x78]));
        // Feed byte-by-byte to exercise incremental buffering.
        let mut got = Vec::new();
        for b in raw_c {
            got.extend(c2s.push(&[b]));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].direction, WsDirection::ClientToServer);
        assert_eq!(got[0].opcode, "TEXT");
        assert_eq!(got[0].payload_preview, "hello netprism");

        let mut s2c = WsFrameDecoder::new(WsDirection::ServerToClient);
        let large = "x".repeat(300);
        let raw_s1 = encode_ws_frame(0x1, large.as_bytes(), None);
        let raw_s2 = encode_ws_frame(0x2, &[0xde, 0xad, 0xbe, 0xef], None);
        let mut combined = raw_s1;
        combined.extend(raw_s2);
        let frames = s2c.push(&combined);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].size_bytes, 300);
        assert_eq!(frames[1].opcode, "BINARY");
    }
}
