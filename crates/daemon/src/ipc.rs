use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawCapturedPacket {
    pub id: u64,
    pub timestamp_ms: i64,
    pub link_type: u32,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
    Status,
    Start { singbox_config: Value },
    Reload { singbox_config: Value },
    Stop,
    StartSniff { interface: String },
    StopSniff,
    PollPackets { after_id: u64, limit: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub singbox_path: Option<String>,
    pub config_path: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonResponse {
    Ok {
        message: String,
    },
    Status(DaemonStatus),
    Packets {
        active: bool,
        interface: String,
        packets: Vec<RawCapturedPacket>,
    },
    Error {
        message: String,
    },
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i]);
        let lo = hex_nibble(bytes[i + 1]);
        if let (Some(h), Some(l)) = (hi, lo) {
            out.push((h << 4) | l);
        }
        i += 2;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn default_ipc_endpoint() -> String {
    #[cfg(unix)]
    {
        "/tmp/netprism-daemon.sock".to_string()
    }
    #[cfg(windows)]
    {
        r"\\.\pipe\netprism-daemon".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ipc_messages() {
        let req = DaemonRequest::Start {
            singbox_config: serde_json::json!({ "log": { "level": "info" } }),
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: DaemonRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(decoded, DaemonRequest::Start { .. }));

        let resp = DaemonResponse::Status(DaemonStatus {
            running: true,
            pid: Some(4242),
            singbox_path: Some("/opt/homebrew/bin/sing-box".into()),
            config_path: Some("/tmp/singbox.json".into()),
            last_error: None,
        });
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert!(resp_json.contains("4242"));

        let sample = vec![0x45, 0x00, 0xab, 0xcd];
        assert_eq!(decode_hex(&encode_hex(&sample)), sample);

        let pkt_resp = DaemonResponse::Packets {
            active: true,
            interface: "utun5".into(),
            packets: vec![RawCapturedPacket {
                id: 7,
                timestamp_ms: 1700000000000,
                link_type: 0,
                raw_hex: encode_hex(&sample),
            }],
        };
        let pj = serde_json::to_string(&pkt_resp).unwrap();
        assert!(pj.contains("utun5"));
    }
}
