use crate::ws::WsFrame;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

fn default_http_version() -> String {
    "HTTP/1.1".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureProtocol {
    #[default]
    Http,
    Https,
    Http2,
    WebSocket,
    Tcp,
    Udp,
    Dns,
}

impl CaptureProtocol {
    pub fn label(&self) -> &'static str {
        match self {
            CaptureProtocol::Http => "HTTP",
            CaptureProtocol::Https => "HTTPS",
            CaptureProtocol::Http2 => "H2",
            CaptureProtocol::WebSocket => "WS",
            CaptureProtocol::Tcp => "TCP",
            CaptureProtocol::Udp => "UDP",
            CaptureProtocol::Dns => "DNS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedExchange {
    pub id: u64,
    pub timestamp_ms: i64,
    #[serde(default)]
    pub protocol: CaptureProtocol,
    #[serde(default)]
    pub remote_port: u16,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    #[serde(default = "default_http_version")]
    pub http_version: String,
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub req_body_preview: String,
    pub resp_body_preview: String,
    pub req_body_len: usize,
    pub resp_body_len: usize,
    pub spilled_req_path: Option<PathBuf>,
    pub spilled_resp_path: Option<PathBuf>,
    pub duration_ms: u64,
    pub rewritten: bool,
    pub matched_rule: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub ws_frames: Vec<WsFrame>,
}

/// Bounded ring-buffer capture store covering HTTP/S/H2, WebSocket, raw TCP, UDP, and DNS.
pub struct CaptureStore {
    max_entries: usize,
    body_spill_bytes: usize,
    spill_dir: PathBuf,
    next_id: u64,
    entries: VecDeque<CapturedExchange>,
    external_index: HashMap<String, u64>,
}

impl CaptureStore {
    pub fn new(max_entries: usize, body_spill_bytes: usize, spill_dir: PathBuf) -> Self {
        if spill_dir.exists() {
            let _ = std::fs::remove_dir_all(&spill_dir);
        }
        let _ = std::fs::create_dir_all(&spill_dir);
        Self {
            max_entries: max_entries.max(16),
            body_spill_bytes: body_spill_bytes.max(1024),
            spill_dir,
            next_id: 1,
            entries: VecDeque::new(),
            external_index: HashMap::new(),
        }
    }

    pub fn spill_dir(&self) -> &PathBuf {
        &self.spill_dir
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> Vec<CapturedExchange> {
        self.entries.iter().rev().cloned().collect()
    }

    pub fn clear(&mut self) {
        for entry in self.entries.drain(..) {
            if let Some(p) = entry.spilled_req_path {
                let _ = std::fs::remove_file(p);
            }
            if let Some(p) = entry.spilled_resp_path {
                let _ = std::fs::remove_file(p);
            }
        }
        self.external_index.clear();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        method: String,
        scheme: String,
        host: String,
        path: String,
        status: u16,
        req_headers: Vec<(String, String)>,
        resp_headers: Vec<(String, String)>,
        req_body: &[u8],
        resp_body: &[u8],
        duration_ms: u64,
        rewritten: bool,
        matched_rule: Option<String>,
    ) -> CapturedExchange {
        self.record_with_process(
            method,
            scheme,
            host,
            path,
            status,
            req_headers,
            resp_headers,
            req_body,
            resp_body,
            duration_ms,
            rewritten,
            matched_rule,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_process(
        &mut self,
        method: String,
        scheme: String,
        host: String,
        path: String,
        status: u16,
        req_headers: Vec<(String, String)>,
        resp_headers: Vec<(String, String)>,
        req_body: &[u8],
        resp_body: &[u8],
        duration_ms: u64,
        rewritten: bool,
        matched_rule: Option<String>,
        process_name: Option<String>,
    ) -> CapturedExchange {
        let id = self.next_id;
        self.next_id += 1;

        let protocol = infer_protocol(&scheme);
        let (req_body_preview, spilled_req_path) = self.preview_or_spill(id, "req", req_body);
        let (resp_body_preview, spilled_resp_path) = self.preview_or_spill(id, "resp", resp_body);

        let item = CapturedExchange {
            id,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            protocol,
            remote_port: 0,
            method,
            scheme,
            host,
            path,
            status,
            http_version: default_http_version(),
            req_headers,
            resp_headers,
            req_body_preview,
            resp_body_preview,
            req_body_len: req_body.len(),
            resp_body_len: resp_body.len(),
            spilled_req_path,
            spilled_resp_path,
            duration_ms,
            rewritten,
            matched_rule,
            process_name,
            ws_frames: Vec::new(),
        };

        self.evict_if_full();
        self.entries.push_back(item.clone());
        item
    }

    /// Inserts an imported exchange (e.g. from HAR) assigning a fresh sequential id.
    pub fn push_existing(&mut self, mut item: CapturedExchange) -> CapturedExchange {
        let id = self.next_id;
        self.next_id += 1;
        item.id = id;
        self.evict_if_full();
        self.entries.push_back(item.clone());
        item
    }

    /// Inserts or updates a live non-HTTP flow mirrored from `sing-box` Clash API `/connections`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_external_flow(
        &mut self,
        external_key: &str,
        protocol: CaptureProtocol,
        host: String,
        port: u16,
        process_name: Option<String>,
        rule_desc: String,
        upload_bytes: usize,
        download_bytes: usize,
    ) {
        if let Some(&id) = self.external_index.get(external_key) {
            if let Some(ex) = self.entries.iter_mut().find(|e| e.id == id) {
                ex.req_body_len = upload_bytes;
                ex.resp_body_len = download_bytes;
                ex.matched_rule = Some(rule_desc);
                return;
            }
        }
        let scheme = match protocol {
            CaptureProtocol::Udp => "udp",
            CaptureProtocol::Dns => "dns",
            _ => "tcp",
        };
        let label = protocol.label();
        let item = self.record_with_process(
            label.to_string(),
            scheme.to_string(),
            host,
            format!(":{}", port),
            0,
            vec![("source".into(), "sing-box TUN/Proxy".into())],
            vec![],
            b"",
            b"",
            0,
            false,
            Some(rule_desc),
            process_name,
        );
        self.set_protocol_and_port(item.id, protocol, port);
        self.update_transfer_stats(item.id, upload_bytes, download_bytes, 0, None);
        self.external_index
            .insert(external_key.to_string(), item.id);
    }

    pub fn set_http_version(&mut self, exchange_id: u64, ver: String) {
        if let Some(ex) = self.entries.iter_mut().find(|e| e.id == exchange_id) {
            ex.http_version = ver.clone();
            if ver == "HTTP/2" && matches!(ex.protocol, CaptureProtocol::Https | CaptureProtocol::Http)
            {
                ex.protocol = CaptureProtocol::Http2;
            }
        }
    }

    pub fn set_protocol_and_port(
        &mut self,
        exchange_id: u64,
        protocol: CaptureProtocol,
        port: u16,
    ) {
        if let Some(ex) = self.entries.iter_mut().find(|e| e.id == exchange_id) {
            ex.protocol = protocol;
            ex.remote_port = port;
        }
    }

    pub fn update_host_and_method(&mut self, exchange_id: u64, host: String, method: String) {
        if let Some(ex) = self.entries.iter_mut().find(|e| e.id == exchange_id) {
            ex.host = host;
            ex.method = method;
        }
    }

    pub fn update_transfer_stats(
        &mut self,
        exchange_id: u64,
        req_len: usize,
        resp_len: usize,
        duration_ms: u64,
        matched_rule: Option<String>,
    ) {
        if let Some(ex) = self.entries.iter_mut().find(|e| e.id == exchange_id) {
            ex.req_body_len = req_len;
            ex.resp_body_len = resp_len;
            ex.duration_ms = duration_ms;
            if matched_rule.is_some() {
                ex.matched_rule = matched_rule;
            }
        }
    }

    pub fn append_ws_frame(&mut self, exchange_id: u64, frame: WsFrame) {
        if let Some(ex) = self.entries.iter_mut().find(|e| e.id == exchange_id) {
            if ex.ws_frames.len() < 300 {
                ex.ws_frames.push(frame);
            }
        }
    }

    fn evict_if_full(&mut self) {
        while self.entries.len() >= self.max_entries {
            if let Some(evicted) = self.entries.pop_front() {
                if let Some(p) = evicted.spilled_req_path {
                    let _ = std::fs::remove_file(p);
                }
                if let Some(p) = evicted.spilled_resp_path {
                    let _ = std::fs::remove_file(p);
                }
                self.external_index.retain(|_, v| *v != evicted.id);
            }
        }
    }

    fn preview_or_spill(&self, id: u64, kind: &str, body: &[u8]) -> (String, Option<PathBuf>) {
        if body.is_empty() {
            return (String::new(), None);
        }

        if body.len() > self.body_spill_bytes {
            let _ = std::fs::create_dir_all(&self.spill_dir);
            let file_path = self.spill_dir.join(format!("flow-{}-{}.bin", id, kind));
            let saved = std::fs::write(&file_path, body).ok().map(|_| file_path);
            let preview_bytes = &body[..body.len().min(2048)];
            let preview = format!(
                "{}\n... [已溢出落盘，总计 {} 字节]",
                format_preview(preview_bytes),
                body.len()
            );
            (preview, saved)
        } else {
            (format_preview(body), None)
        }
    }
}

fn infer_protocol(scheme: &str) -> CaptureProtocol {
    match scheme.to_ascii_lowercase().as_str() {
        "https" => CaptureProtocol::Https,
        "ws" | "wss" => CaptureProtocol::WebSocket,
        "tcp" | "tls" => CaptureProtocol::Tcp,
        "udp" => CaptureProtocol::Udp,
        "dns" => CaptureProtocol::Dns,
        _ => CaptureProtocol::Http,
    }
}

fn format_preview(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(e) => {
            // Avoid turning valid UTF-8 CJK/Unicode text truncated mid-character into `<binary>`.
            let valid_up_to = e.valid_up_to();
            if valid_up_to > 0 && bytes.len() - valid_up_to <= 3 {
                if let Ok(prefix) = std::str::from_utf8(&bytes[..valid_up_to]) {
                    return prefix.to_string();
                }
            }
            format!("<binary {} bytes>", bytes.len())
        }
    }
}

impl Drop for CaptureStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.spill_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_and_spills_large_bodies() {
        let spill_dir = std::env::temp_dir().join(format!(
            "netprism-store-test-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let mut store = CaptureStore::new(16, 1024, spill_dir.clone());
        let big_body = vec![b'A'; 4096];

        let first = store.record(
            "POST".into(),
            "https".into(),
            "example.com".into(),
            "/upload".into(),
            200,
            vec![],
            vec![],
            &big_body,
            b"ok",
            12,
            false,
            None,
        );

        assert!(first.spilled_req_path.as_ref().unwrap().exists());
        assert!(first.spilled_resp_path.is_none());
        assert!(first.req_body_preview.contains("已溢出落盘"));

        for i in 0..20 {
            store.record(
                "GET".into(),
                "http".into(),
                "example.com".into(),
                format!("/{}", i),
                200,
                vec![],
                vec![],
                b"",
                b"hi",
                1,
                false,
                None,
            );
        }

        assert_eq!(store.len(), 16);
        assert!(!first.spilled_req_path.unwrap().exists());

        let _ = std::fs::remove_dir_all(&spill_dir);
    }

    #[test]
    fn utf8_preview_does_not_degrade_cjk_truncated_mid_char() {
        // 3-byte UTF-8 char '你' cut after 2 bytes
        let bytes = "你好".as_bytes();
        let truncated = &bytes[..5];
        assert_eq!(format_preview(truncated), "你");
        assert!(!format_preview(truncated).contains("<binary"));
    }
}
