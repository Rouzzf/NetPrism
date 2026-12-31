#![allow(deprecated)]

use chrono::Local;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockStatus {
    Unlocked,
    RegionLimited,
    Blocked,
    Error,
}

impl UnlockStatus {
    pub fn label(&self) -> &'static str {
        match self {
            UnlockStatus::Unlocked => "解锁",
            UnlockStatus::RegionLimited => "受限",
            UnlockStatus::Blocked => "未解锁",
            UnlockStatus::Error => "超时",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceUnlockResult {
    pub service: String,
    pub status: UnlockStatus,
    pub region: String,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockReport {
    pub via_proxy: bool,
    pub checked_at: String,
    pub results: Vec<ServiceUnlockResult>,
}

const AI_UNSUPPORTED_REGIONS: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"];

pub fn classify_cf_trace(service: &str, status: u16, body: &str) -> (UnlockStatus, String, String) {
    if status == 403 || status == 451 {
        return (
            UnlockStatus::Blocked,
            String::new(),
            format!("HTTP {} (被风控/拦截)", status),
        );
    }
    let loc = body
        .lines()
        .find_map(|l| l.strip_prefix("loc="))
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    if loc.is_empty() {
        return if status == 200 {
            (UnlockStatus::Unlocked, "??".into(), format!("HTTP {}", status))
        } else {
            (
                UnlockStatus::Error,
                String::new(),
                format!("HTTP {}", status),
            )
        };
    }
    if AI_UNSUPPORTED_REGIONS.contains(&loc.as_str()) {
        (
            UnlockStatus::Blocked,
            loc.clone(),
            format!("{} 不在 {} 官方支持区域", loc, service),
        )
    } else {
        (
            UnlockStatus::Unlocked,
            loc.clone(),
            format!("{} 地区可用", loc),
        )
    }
}

pub fn classify_netflix_status(status: u16, body: &str) -> (UnlockStatus, String, String) {
    match status {
        200 => {
            if body.contains("oh no") || body.contains("Not Available") {
                (UnlockStatus::RegionLimited, String::new(), "仅自制剧".into())
            } else {
                let region = extract_quoted_region(body, "\"country\":\"").unwrap_or_default();
                (
                    UnlockStatus::Unlocked,
                    region,
                    "完整解锁非自制剧".into(),
                )
            }
        }
        404 => (
            UnlockStatus::RegionLimited,
            String::new(),
            "仅限 Netflix 自制剧 (Originals)".into(),
        ),
        403 => (
            UnlockStatus::Blocked,
            String::new(),
            "IP 被 Netflix 拦截 (403)".into(),
        ),
        _ => (UnlockStatus::Error, String::new(), format!("HTTP {}", status)),
    }
}

pub fn classify_youtube_status(status: u16, body: &str, location: &str) -> (UnlockStatus, String, String) {
    let region = extract_quoted_region(body, "\"INNERTUBE_CONTEXT_GL\":\"")
        .or_else(|| extract_quoted_region(body, "\"GL\":\""))
        .unwrap_or_default();
    if body.contains("Premium is not available in your country")
        || location.contains("unsupported")
    {
        (
            UnlockStatus::RegionLimited,
            region,
            "当前地区不支持 YouTube Premium".into(),
        )
    } else if status == 200 || status == 302 || status == 301 {
        let msg = if region.is_empty() {
            "Premium 可用".into()
        } else {
            format!("{} 可用", region)
        };
        (UnlockStatus::Unlocked, region, msg)
    } else {
        (UnlockStatus::Error, region, format!("HTTP {}", status))
    }
}

pub fn classify_gemini_status(status: u16, location: &str, body: &str) -> (UnlockStatus, String, String) {
    let lower_loc = location.to_ascii_lowercase();
    if lower_loc.contains("sorry") || lower_loc.contains("unsupported") || status == 451 {
        return (
            UnlockStatus::Blocked,
            String::new(),
            "当前出口地区不支持 Gemini".into(),
        );
    }
    if body.contains("unsupported_country") || body.contains("isn’t currently supported") {
        return (
            UnlockStatus::Blocked,
            String::new(),
            "地区受限".into(),
        );
    }
    if (200..400).contains(&status) {
        (UnlockStatus::Unlocked, String::new(), "正常访问".into())
    } else {
        (UnlockStatus::Error, String::new(), format!("HTTP {}", status))
    }
}

pub fn classify_disney_status(status: u16, location: &str) -> (UnlockStatus, String, String) {
    let lower = location.to_ascii_lowercase();
    if lower.contains("unavailable") || status == 451 {
        (UnlockStatus::Blocked, String::new(), "当前地区未开通 Disney+".into())
    } else if status == 403 {
        (UnlockStatus::Blocked, String::new(), "IP 被拦截 (403)".into())
    } else if (200..400).contains(&status) {
        (UnlockStatus::Unlocked, String::new(), "区域可访问".into())
    } else {
        (UnlockStatus::Error, String::new(), format!("HTTP {}", status))
    }
}

fn extract_quoted_region(text: &str, marker: &str) -> Option<String> {
    let pos = text.find(marker)?;
    let rest = &text[pos + marker.len()..];
    let end = rest.find('"')?;
    let val = rest[..end].trim().to_ascii_uppercase();
    (val.len() == 2 && val.bytes().all(|b| b.is_ascii_alphabetic())).then_some(val)
}

fn build_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn https_get_simple(
    connector: &TlsConnector,
    proxy_addr: Option<SocketAddr>,
    host: &str,
    path: &str,
) -> anyhow::Result<(u16, String, String, u64)> {
    let started = Instant::now();
    let stream = match proxy_addr {
        Some(paddr) => {
            let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(paddr)).await??;
            let connect_req = format!(
                "CONNECT {}:443 HTTP/1.1\r\nHost: {}:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
                host, host
            );
            s.write_all(connect_req.as_bytes()).await?;
            let mut resp = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut resp)).await??;
            let head = String::from_utf8_lossy(&resp[..n]);
            if !head.contains(" 200") {
                anyhow::bail!("CONNECT failed: {}", head.lines().next().unwrap_or(""));
            }
            s
        }
        None => {
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, 443))).await??
        }
    };

    let sni = ServerName::try_from(host.to_string())?;
    let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(sni, stream)).await??;
    let resp = send_get_and_read(&mut tls, host, path).await?;
    Ok((resp.0, resp.1, resp.2, started.elapsed().as_millis() as u64))
}

async fn send_get_and_read<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
) -> anyhow::Result<(u16, String, String)> {
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36\r\nAccept: text/html,text/plain,*/*\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n",
        path, host
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let max_bytes = 64 * 1024;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || buf.len() >= max_bytes {
            break;
        }
        match tokio::time::timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => break,
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    let (head, raw_body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw.as_ref(), ""));
    let body = crate::net_tools::decode_chunked_body_if_needed(head, raw_body);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let location = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap_or_default();
    Ok((status, location, body))
}

pub async fn probe_service_unlocks(proxy_addr: Option<SocketAddr>) -> UnlockReport {
    let connector = Arc::new(build_tls_connector());
    let targets = [
        ("ChatGPT", "chatgpt.com", "/cdn-cgi/trace"),
        ("Claude", "claude.ai", "/cdn-cgi/trace"),
        ("Gemini", "gemini.google.com", "/"),
        ("YouTube", "www.youtube.com", "/premium"),
        ("Netflix", "www.netflix.com", "/title/81280792"),
        ("Disney+", "www.disneyplus.com", "/"),
    ];

    let mut handles = Vec::with_capacity(targets.len());
    for (svc, host, path) in targets {
        let conn = Arc::clone(&connector);
        handles.push(tokio::spawn(async move {
            match https_get_simple(&conn, proxy_addr, host, path).await {
                Ok((status, location, body, latency_ms)) => {
                    let (st, region, detail) = match svc {
                        "ChatGPT" | "Claude" => classify_cf_trace(svc, status, &body),
                        "Netflix" => classify_netflix_status(status, &body),
                        "YouTube" => classify_youtube_status(status, &body, &location),
                        "Gemini" => classify_gemini_status(status, &location, &body),
                        "Disney+" => classify_disney_status(status, &location),
                        _ => (UnlockStatus::Error, String::new(), "unknown".into()),
                    };
                    ServiceUnlockResult {
                        service: svc.into(),
                        status: st,
                        region,
                        latency_ms,
                        detail,
                    }
                }
                Err(e) => ServiceUnlockResult {
                    service: svc.into(),
                    status: UnlockStatus::Error,
                    region: String::new(),
                    latency_ms: 0,
                    detail: e.to_string(),
                },
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }

    UnlockReport {
        via_proxy: proxy_addr.is_some(),
        checked_at: Local::now().format("%H:%M:%S").to_string(),
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ai_and_streaming_responses() {
        let (st, loc, _) = classify_cf_trace("ChatGPT", 200, "fl=1\nloc=US\n");
        assert_eq!(st, UnlockStatus::Unlocked);
        assert_eq!(loc, "US");

        let (st2, loc2, _) = classify_cf_trace("Claude", 200, "fl=1\nloc=HK\n");
        assert_eq!(st2, UnlockStatus::Blocked);
        assert_eq!(loc2, "HK");

        assert_eq!(classify_netflix_status(200, "ok").0, UnlockStatus::Unlocked);
        assert_eq!(
            classify_netflix_status(404, "").0,
            UnlockStatus::RegionLimited
        );
        assert_eq!(
            classify_youtube_status(200, r#"{"INNERTUBE_CONTEXT_GL":"JP"}"#, "").1,
            "JP"
        );
        assert_eq!(
            classify_gemini_status(302, "https://gemini.google.com/unsupported", "").0,
            UnlockStatus::Blocked
        );
        assert_eq!(
            classify_disney_status(302, "https://www.disneyplus.com/unavailable").0,
            UnlockStatus::Blocked
        );
    }
}
