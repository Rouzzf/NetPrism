use crate::store::{CaptureProtocol, CapturedExchange};
use anyhow::{Context, Result};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// =========================================================================
// 1. Server-Sent Events (SSE) Stream Decoder (OpenAI / Claude / Gemini)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub id: Option<String>,
    pub data: String,
    pub pretty_json: Option<String>,
}

pub fn parse_sse_events(body: &str) -> Vec<SseEvent> {
    let mut events = Vec::new();
    let normalized = body.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        let block = block.trim();
        if block.is_empty() {
            continue;
        }
        let mut event = "message".to_string();
        let mut id = None;
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if line.starts_with(':') {
                continue;
            }
            if let Some(v) = line.strip_prefix("event:") {
                event = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("id:") {
                id = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("data:") {
                data_lines.push(v.strip_prefix(' ').unwrap_or(v).to_string());
            }
        }
        if !data_lines.is_empty() {
            let data = data_lines.join("\n");
            let pretty_json = serde_json::from_str::<Value>(&data)
                .ok()
                .and_then(|v| serde_json::to_string_pretty(&v).ok());
            events.push(SseEvent {
                event,
                id,
                data,
                pretty_json,
            });
        }
    }
    events
}

// =========================================================================
// 2. Schema-less Protobuf / gRPC Wire Format Decoder
// =========================================================================

pub fn decode_grpc_or_protobuf(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    // Check optional 5-byte gRPC frame header: [compressed: 0|1][len: u32 BE]
    let (header_note, payload) = if raw.len() >= 5 && (raw[0] == 0 || raw[0] == 1) {
        let frame_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        if frame_len > 0 && 5 + frame_len <= raw.len() {
            (
                Some(format!(
                    "gRPC Frame (compressed={}, {} bytes)",
                    raw[0] == 1,
                    frame_len
                )),
                &raw[5..5 + frame_len],
            )
        } else {
            (None, raw)
        }
    } else {
        (None, raw)
    };

    let mut lines = Vec::new();
    if let Some(note) = header_note {
        lines.push(note);
    }
    if decode_proto_message(payload, 0, &mut lines) && !lines.is_empty() {
        Some(lines.join("\n"))
    } else {
        None
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn decode_proto_message(buf: &[u8], depth: usize, out: &mut Vec<String>) -> bool {
    if depth > 4 || buf.is_empty() {
        return false;
    }
    let indent = "  ".repeat(depth);
    let mut pos = 0usize;
    let mut field_count = 0usize;

    while pos < buf.len() && field_count < 128 {
        let Some(tag) = read_varint(buf, &mut pos) else {
            return false;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return false;
        }
        match wire_type {
            0 => {
                let Some(val) = read_varint(buf, &mut pos) else {
                    return false;
                };
                out.push(format!("{}field #{} (varint): {}", indent, field_num, val));
            }
            1 => {
                if pos + 8 > buf.len() {
                    return false;
                }
                let Ok(bytes) = buf[pos..pos + 8].try_into() else {
                    return false;
                };
                let val = u64::from_le_bytes(bytes);
                pos += 8;
                out.push(format!(
                    "{}field #{} (fixed64): {} (0x{:016x})",
                    indent, field_num, val, val
                ));
            }
            2 => {
                let Some(len) = read_varint(buf, &mut pos) else {
                    return false;
                };
                let len = len as usize;
                if pos + len > buf.len() {
                    return false;
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                if let Ok(s) = std::str::from_utf8(slice) {
                    if !s.is_empty()
                        && s.chars()
                            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                    {
                        out.push(format!(
                            "{}field #{} (string, {}B): \"{}\"",
                            indent, field_num, len, s
                        ));
                        field_count += 1;
                        continue;
                    }
                }
                let mut nested = Vec::new();
                if len > 0 && decode_proto_message(slice, depth + 1, &mut nested) {
                    out.push(format!("{}field #{} (message, {}B) {{", indent, field_num, len));
                    out.extend(nested);
                    out.push(format!("{}}}", indent));
                } else {
                    let preview: String = slice
                        .iter()
                        .take(16)
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    out.push(format!(
                        "{}field #{} (bytes, {}B): {}",
                        indent, field_num, len, preview
                    ));
                }
            }
            5 => {
                if pos + 4 > buf.len() {
                    return false;
                }
                let Ok(bytes) = buf[pos..pos + 4].try_into() else {
                    return false;
                };
                let val = u32::from_le_bytes(bytes);
                pos += 4;
                out.push(format!(
                    "{}field #{} (fixed32): {} (0x{:08x})",
                    indent, field_num, val, val
                ));
            }
            _ => return false,
        }
        field_count += 1;
    }

    pos == buf.len() && field_count > 0
}

// =========================================================================
// 3. HAR 1.2 Importer
// =========================================================================

pub fn import_har(raw_json: &str) -> Result<Vec<CapturedExchange>> {
    let root: Value = serde_json::from_str(raw_json).context("HAR JSON 格式无效")?;
    let entries = root
        .pointer("/log/entries")
        .and_then(|v| v.as_array())
        .context("缺少 log.entries 数组")?;

    let mut out = Vec::with_capacity(entries.len());
    for (idx, item) in entries.iter().enumerate() {
        let req = &item["request"];
        let resp = &item["response"];
        let full_url = req["url"].as_str().unwrap_or("");
        let (scheme, host, path) = if let Ok(u) = url::Url::parse(full_url) {
            let p = match u.query() {
                Some(q) => format!("{}?{}", u.path(), q),
                None => u.path().to_string(),
            };
            (
                u.scheme().to_string(),
                u.host_str().unwrap_or("unknown").to_string(),
                p,
            )
        } else {
            ("http".into(), "unknown".into(), "/".into())
        };
        let req_headers = parse_har_headers(&req["headers"]);
        let resp_headers = parse_har_headers(&resp["headers"]);
        let req_body = req
            .pointer("/postData/text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let resp_body = resp
            .pointer("/content/text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let ts = item["startedDateTime"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
        let duration_ms = item["time"].as_u64().unwrap_or(0);
        let protocol = match scheme.to_ascii_lowercase().as_str() {
            "ws" | "wss" => CaptureProtocol::WebSocket,
            "tcp" => CaptureProtocol::Tcp,
            "udp" => CaptureProtocol::Udp,
            "dns" => CaptureProtocol::Dns,
            _ => CaptureProtocol::Http,
        };
        out.push(CapturedExchange {
            id: (idx + 1) as u64,
            timestamp_ms: ts,
            protocol,
            remote_port: 0,
            method: req["method"].as_str().unwrap_or("GET").to_string(),
            scheme,
            host,
            path,
            status: resp["status"].as_u64().unwrap_or(0) as u16,
            http_version: req["httpVersion"].as_str().unwrap_or("HTTP/1.1").to_string(),
            req_headers,
            resp_headers,
            req_body_preview: req_body.clone(),
            resp_body_preview: resp_body.clone(),
            req_body_len: req["bodySize"]
                .as_i64()
                .filter(|&n| n >= 0)
                .map(|n| n as usize)
                .unwrap_or(req_body.len()),
            resp_body_len: resp["bodySize"]
                .as_i64()
                .filter(|&n| n >= 0)
                .map(|n| n as usize)
                .unwrap_or(resp_body.len()),
            spilled_req_path: None,
            spilled_resp_path: None,
            duration_ms,
            rewritten: false,
            matched_rule: Some("HAR Import".into()),
            process_name: None,
            ws_frames: Vec::new(),
        });
    }
    Ok(out)
}

fn parse_har_headers(val: &Value) -> Vec<(String, String)> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    let k = h["name"].as_str()?;
                    let v = h["value"].as_str().unwrap_or("");
                    Some((k.to_string(), v.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sse_events_and_pretty_json() {
        let body = "event: delta\nid: 1\ndata: {\"text\":\"hi\"}\n\ndata: [DONE]\n\n";
        let events = parse_sse_events(body);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event, "delta");
        assert_eq!(events[0].id.as_deref(), Some("1"));
        assert!(events[0].pretty_json.as_deref().unwrap().contains("\"text\": \"hi\""));
        assert_eq!(events[1].data, "[DONE]");
    }

    #[test]
    fn decodes_grpc_framed_protobuf_message() {
        // field #1 (varint) = 42, field #2 (string) = "hello"
        let msg: Vec<u8> = vec![0x08, 42, 0x12, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let mut framed = vec![0x00, 0x00, 0x00, 0x00, msg.len() as u8];
        framed.extend_from_slice(&msg);
        let decoded = decode_grpc_or_protobuf(&framed).expect("valid grpc protobuf");
        assert!(decoded.contains("gRPC Frame"));
        assert!(decoded.contains("field #1 (varint): 42"));
        assert!(decoded.contains("field #2 (string, 5B): \"hello\""));
    }

    #[test]
    fn imports_exported_har_roundtrip() {
        let sample = CapturedExchange {
            id: 99,
            timestamp_ms: 1700000000000,
            protocol: CaptureProtocol::Http,
            remote_port: 443,
            method: "POST".into(),
            scheme: "https".into(),
            host: "api.example.com".into(),
            path: "/v1/chat?stream=1".into(),
            status: 200,
            http_version: "HTTP/2".into(),
            req_headers: vec![("content-type".into(), "application/json".into())],
            resp_headers: vec![("content-type".into(), "application/json".into())],
            req_body_preview: r#"{"hi":true}"#.into(),
            resp_body_preview: r#"{"ok":true}"#.into(),
            req_body_len: 12,
            resp_body_len: 11,
            spilled_req_path: None,
            spilled_resp_path: None,
            duration_ms: 88,
            rewritten: false,
            matched_rule: None,
            process_name: None,
            ws_frames: Vec::new(),
        };
        let har = crate::server::export_har(&[sample]);
        let imported = import_har(&har).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].method, "POST");
        assert_eq!(imported[0].host, "api.example.com");
        assert_eq!(imported[0].path, "/v1/chat?stream=1");
        assert_eq!(imported[0].status, 200);
        assert_eq!(imported[0].resp_body_preview, r#"{"ok":true}"#);
    }
}
