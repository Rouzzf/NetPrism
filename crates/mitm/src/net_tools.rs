#![allow(deprecated)]

use crate::decoders::{SseEvent, parse_sse_events};
use crate::ws::{WsDirection, WsFrameDecoder, encode_ws_frame};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use chrono::Local;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;
use url::Url;

fn build_tls_connector() -> Arc<TlsConnector> {
    crate::ca::client_tls_connector()
}

async fn connect_tcp_maybe_proxy(
    proxy_addr: Option<SocketAddr>,
    host: &str,
    port: u16,
    use_connect: bool,
) -> Result<TcpStream> {
    match proxy_addr {
        Some(pa) if use_connect => {
            let mut s = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(pa)).await??;
            let req = format!(
                "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
                host, port, host, port
            );
            tokio::time::timeout(Duration::from_secs(6), s.write_all(req.as_bytes())).await??;
            let mut buf = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(6), s.read(&mut buf)).await??;
            let head = String::from_utf8_lossy(&buf[..n]);
            let status_line = head.lines().next().unwrap_or("");
            let code = status_line.split_whitespace().nth(1).unwrap_or("");
            if code != "200" {
                bail!("proxy CONNECT failed: {}", status_line);
            }
            Ok(s)
        }
        Some(pa) => Ok(tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(pa)).await??),
        None => {
            Ok(tokio::time::timeout(Duration::from_secs(6), TcpStream::connect((host, port))).await??)
        }
    }
}

// =========================================================================
// 1. Continuous Ping & MTR Quality Monitor
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingSample {
    pub seq: usize,
    pub rtt_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtrHopStat {
    pub hop: usize,
    pub host: String,
    pub loss_pct: f32,
    pub last_ms: Option<f32>,
    pub avg_ms: Option<f32>,
    pub min_ms: Option<f32>,
    pub max_ms: Option<f32>,
    pub jitter_ms: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtrReport {
    pub target: String,
    pub port: u16,
    pub loss_pct: f32,
    pub avg_ms: Option<f32>,
    pub min_ms: Option<f32>,
    pub max_ms: Option<f32>,
    pub jitter_ms: f32,
    pub samples: Vec<PingSample>,
    pub hops: Vec<MtrHopStat>,
}

pub async fn run_mtr_and_ping(
    target: &str,
    port: u16,
    count: usize,
    proxy_addr: Option<SocketAddr>,
) -> MtrReport {
    let target_clean = target.trim().to_string();
    let rounds = count.clamp(1, 20);
    let mut samples = Vec::with_capacity(rounds);
    let mut rtts = Vec::new();

    for seq in 1..=rounds {
        let started = Instant::now();
        let res = connect_tcp_maybe_proxy(proxy_addr, &target_clean, port, proxy_addr.is_some()).await;
        match res {
            Ok(_) => {
                let ms = started.elapsed().as_millis() as u64;
                rtts.push(ms as f32);
                samples.push(PingSample {
                    seq,
                    rtt_ms: Some(ms),
                    detail: if proxy_addr.is_some() {
                        format!("经代理 {}:{} 建连成功", target_clean, port)
                    } else {
                        format!("TCP {}:{} 连通", target_clean, port)
                    },
                });
            }
            Err(e) => {
                samples.push(PingSample {
                    seq,
                    rtt_ms: None,
                    detail: e.to_string(),
                });
            }
        }
        if seq < rounds {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    let (loss_pct, avg_ms, min_ms, max_ms, jitter_ms) = compute_rtt_stats(rounds, &rtts);

    let trace_target = target_clean.clone();
    let hops = tokio::task::spawn_blocking(move || run_os_traceroute_hops(&trace_target))
        .await
        .unwrap_or_default();

    MtrReport {
        target: target_clean,
        port,
        loss_pct,
        avg_ms,
        min_ms,
        max_ms,
        jitter_ms,
        samples,
        hops,
    }
}

pub fn compute_rtt_stats(sent: usize, rtts: &[f32]) -> (f32, Option<f32>, Option<f32>, Option<f32>, f32) {
    if sent == 0 {
        return (0.0, None, None, None, 0.0);
    }
    let lost = sent.saturating_sub(rtts.len());
    let loss_pct = (lost as f32 / sent as f32) * 100.0;
    if rtts.is_empty() {
        return (loss_pct, None, None, None, 0.0);
    }
    let min_v = rtts.iter().copied().fold(f32::INFINITY, f32::min);
    let max_v = rtts.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let avg_v = rtts.iter().sum::<f32>() / rtts.len() as f32;
    let jitter = if rtts.len() > 1 {
        let mut diffs = 0.0f32;
        for w in rtts.windows(2) {
            diffs += (w[1] - w[0]).abs();
        }
        diffs / (rtts.len() - 1) as f32
    } else {
        0.0
    };
    (loss_pct, Some(avg_v), Some(min_v), Some(max_v), jitter)
}

fn run_os_traceroute_hops(target: &str) -> Vec<MtrHopStat> {
    let output = if cfg!(target_os = "windows") {
        std::process::Command::new("tracert")
            .args(["-d", "-h", "12", "-w", "800", target])
            .output()
    } else {
        std::process::Command::new("traceroute")
            .args(["-n", "-m", "12", "-q", "2", "-w", "1", target])
            .output()
    };
    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut hops = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(hop_s) = parts.next() else {
            continue;
        };
        let Ok(hop) = hop_s.parse::<usize>() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() {
            continue;
        }
        let mut host = "*".to_string();
        let mut ms_vals = Vec::new();
        let mut stars = 0usize;
        for tok in &rest {
            if *tok == "*" {
                stars += 1;
            } else if host == "*" && (tok.contains('.') || tok.contains(':')) {
                host = (*tok).to_string();
            } else if let Ok(v) = tok.trim_end_matches("ms").parse::<f32>() {
                if v > 0.0 && v < 10_000.0 {
                    ms_vals.push(v);
                }
            }
        }
        let total = (ms_vals.len() + stars).max(1);
        let (loss_pct, avg_ms, min_ms, max_ms, jitter_ms) = compute_rtt_stats(total, &ms_vals);
        hops.push(MtrHopStat {
            hop,
            host,
            loss_pct,
            last_ms: ms_vals.last().copied(),
            avg_ms,
            min_ms,
            max_ms,
            jitter_ms,
        });
    }
    hops
}

// =========================================================================
// 2. HTTP Waterfall Profiler (httpstat) + Concurrent Benchmark (wrk)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpWaterfallReport {
    pub url: String,
    pub status: u16,
    pub http_version: String,
    pub dns_ms: u64,
    pub tcp_ms: u64,
    pub tls_ms: u64,
    pub ttfb_ms: u64,
    pub transfer_ms: u64,
    pub total_ms: u64,
    pub body_bytes: usize,
    pub security_score: u8,
    pub security_checks: Vec<(String, bool, String)>,
}

pub fn audit_security_headers(headers: &[(String, String)], is_https: bool) -> (u8, Vec<(String, bool, String)>) {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let mut checks = Vec::new();
    let mut score = 0u8;

    let hsts = get("strict-transport-security");
    if is_https && hsts.is_some() {
        score += 20;
        checks.push(("HSTS".into(), true, hsts.unwrap_or("").to_string()));
    } else if is_https {
        checks.push(("HSTS".into(), false, "缺失 Strict-Transport-Security".into()));
    } else {
        checks.push(("HTTPS".into(), false, "明文 HTTP（建议启用 TLS）".into()));
    }

    if let Some(v) = get("content-security-policy") {
        score += 20;
        checks.push(("CSP".into(), true, v.chars().take(48).collect()));
    } else {
        checks.push(("CSP".into(), false, "缺失 Content-Security-Policy".into()));
    }

    if let Some(v) = get("x-frame-options") {
        score += 15;
        checks.push(("X-Frame-Options".into(), true, v.to_string()));
    } else {
        checks.push(("X-Frame-Options".into(), false, "未防点击劫持".into()));
    }

    if let Some(v) = get("x-content-type-options") {
        score += 15;
        checks.push(("X-Content-Type-Options".into(), true, v.to_string()));
    } else {
        checks.push(("X-Content-Type-Options".into(), false, "建议设为 nosniff".into()));
    }

    if let Some(v) = get("referrer-policy") {
        score += 15;
        checks.push(("Referrer-Policy".into(), true, v.to_string()));
    } else {
        checks.push(("Referrer-Policy".into(), false, "未显式配置 Referrer-Policy".into()));
    }

    if let Some(v) = get("access-control-allow-origin") {
        let ok = v.trim() != "*";
        if ok {
            score += 15;
        }
        checks.push((
            "CORS".into(),
            ok,
            if ok {
                v.to_string()
            } else {
                "宽松通配符 *（注意敏感接口风险）".into()
            },
        ));
    } else {
        score += 15;
        checks.push(("CORS".into(), true, "未暴露跨域头 (默认同源)".into()));
    }

    (score, checks)
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` payloads when the header is present.
/// Falls back cleanly to the raw body on malformed input.
pub fn decode_chunked_body_if_needed(headers: &str, body: &str) -> String {
    let is_chunked = headers.lines().any(|l| {
        let Some((k, v)) = l.split_once(':') else {
            return false;
        };
        k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
    });
    if !is_chunked {
        return body.to_string();
    }
    let bytes = body.as_bytes();
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(bytes.len());
    while pos < bytes.len() {
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(bytes.len());
        let raw_len = String::from_utf8_lossy(&bytes[pos..line_end]);
        let hex = raw_len
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
            return body.to_string();
        };
        pos = (line_end + 1).min(bytes.len());
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > bytes.len() {
            out.extend_from_slice(&bytes[pos..]);
            break;
        }
        out.extend_from_slice(&bytes[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos < bytes.len() && bytes[pos] == b'\r' {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] == b'\n' {
            pos += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

async fn read_http1_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body: usize,
) -> Result<(u16, String, Vec<(String, String)>, usize, u64, u64)> {
    let started = Instant::now();
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(8), stream.read(&mut tmp)).await??;
        if n == 0 {
            bail!("connection closed before HTTP headers");
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            bail!("HTTP headers too large");
        }
    };
    let ttfb_ms = started.elapsed().as_millis() as u64;
    let head_str = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("");
    let mut sl = status_line.split_whitespace();
    let http_version = sl.next().unwrap_or("HTTP/1.1").to_string();
    let status = sl.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body_bytes = raw.len().saturating_sub(head_end);
    while body_bytes < max_body {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => body_bytes += n,
            Ok(Err(_)) => break,
        }
    }
    let transfer_ms = started.elapsed().as_millis().saturating_sub(ttfb_ms as u128) as u64;
    Ok((status, http_version, headers, body_bytes, ttfb_ms, transfer_ms))
}

pub async fn inspect_http_waterfall(
    raw_url: &str,
    proxy_addr: Option<SocketAddr>,
) -> Result<HttpWaterfallReport> {
    let url = Url::parse(raw_url.trim()).context("请输入完整 URL（含 http:// 或 https://）")?;
    let is_https = url.scheme() == "https";
    let host = url.host_str().context("URL 缺少主机名")?.to_string();
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let total_start = Instant::now();

    let (dns_ms, target_addr) = if let Some(pa) = proxy_addr {
        (0, pa)
    } else {
        let d0 = Instant::now();
        let addr = tokio::net::lookup_host((host.as_str(), port))
            .await?
            .next()
            .context("DNS 解析无结果")?;
        (d0.elapsed().as_millis() as u64, addr)
    };

    let t0 = Instant::now();
    let mut tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(target_addr)).await??;
    let tcp_ms = t0.elapsed().as_millis() as u64;

    if proxy_addr.is_some() && is_https {
        let req = format!(
            "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
            host, port, host, port
        );
        tcp.write_all(req.as_bytes()).await?;
        let mut buf = [0u8; 512];
        let n = tcp.read(&mut buf).await?;
        if !String::from_utf8_lossy(&buf[..n]).contains(" 200") {
            bail!("proxy CONNECT failed");
        }
    }

    let req_target = if proxy_addr.is_some() && !is_https {
        raw_url.trim().to_string()
    } else {
        path
    };
    let req_raw = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: NetPrism-Waterfall/1.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        req_target, host
    );

    let (tls_ms, ttfb_ms, transfer_ms, status, http_version, headers, body_bytes) = if is_https {
        let s0 = Instant::now();
        let conn = build_tls_connector();
        let sni = ServerName::try_from(host.clone())?;
        let mut tls = tokio::time::timeout(Duration::from_secs(6), conn.connect(sni, tcp)).await??;
        let tls_ms = s0.elapsed().as_millis() as u64;
        tls.write_all(req_raw.as_bytes()).await?;
        let (st, ver, hdrs, bytes, ttfb, xfer) = read_http1_response(&mut tls, 512 * 1024).await?;
        (tls_ms, ttfb, xfer, st, ver, hdrs, bytes)
    } else {
        tcp.write_all(req_raw.as_bytes()).await?;
        let (st, ver, hdrs, bytes, ttfb, xfer) = read_http1_response(&mut tcp, 512 * 1024).await?;
        (0, ttfb, xfer, st, ver, hdrs, bytes)
    };

    let (security_score, security_checks) = audit_security_headers(&headers, is_https);
    Ok(HttpWaterfallReport {
        url: raw_url.trim().to_string(),
        status,
        http_version,
        dns_ms,
        tcp_ms,
        tls_ms,
        ttfb_ms,
        transfer_ms,
        total_ms: total_start.elapsed().as_millis() as u64,
        body_bytes,
        security_score,
        security_checks,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpBenchReport {
    pub url: String,
    pub method: String,
    pub concurrency: usize,
    pub total_requests: usize,
    pub ok_count: usize,
    pub err_count: usize,
    pub duration_ms: u64,
    pub qps: f64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub total_bytes: usize,
    pub status_counts: Vec<(u16, usize)>,
}

pub async fn run_http_benchmark(
    raw_url: &str,
    method: &str,
    concurrency: usize,
    total_requests: usize,
    proxy_addr: Option<SocketAddr>,
) -> Result<HttpBenchReport> {
    let url = Url::parse(raw_url.trim()).context("压测 URL 格式无效")?;
    let is_https = url.scheme() == "https";
    let host = url.host_str().context("URL 缺少主机名")?.to_string();
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let method_up = if method.trim().is_empty() {
        "GET".to_string()
    } else {
        method.trim().to_ascii_uppercase()
    };
    let conc = concurrency.clamp(1, 64);
    let total = total_requests.clamp(1, 500);
    let tls_conn = build_tls_connector();
    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(total);

    for _ in 0..total {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let host_c = host.clone();
        let path_c = path.clone();
        let url_c = raw_url.trim().to_string();
        let m_c = method_up.clone();
        let tc = Arc::clone(&tls_conn);
        tasks.push(tokio::spawn(async move {
            let _p = permit;
            let t0 = Instant::now();
            let res: Result<(u16, usize)> = async {
                let mut stream = connect_tcp_maybe_proxy(proxy_addr, &host_c, port, is_https).await?;
                let req_target = if proxy_addr.is_some() && !is_https {
                    url_c
                } else {
                    path_c
                };
                let req_raw = format!(
                    "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    m_c, req_target, host_c
                );
                if is_https {
                    let sni = ServerName::try_from(host_c)?;
                    let mut tls = tc.connect(sni, stream).await?;
                    tls.write_all(req_raw.as_bytes()).await?;
                    let (st, _, _, bytes, _, _) = read_http1_response(&mut tls, 256 * 1024).await?;
                    Ok((st, bytes))
                } else {
                    stream.write_all(req_raw.as_bytes()).await?;
                    let (st, _, _, bytes, _, _) = read_http1_response(&mut stream, 256 * 1024).await?;
                    Ok((st, bytes))
                }
            }
            .await;
            (t0.elapsed().as_secs_f64() * 1000.0, res)
        }));
    }

    let mut latencies = Vec::with_capacity(total);
    let mut status_map: HashMap<u16, usize> = HashMap::new();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut total_bytes = 0usize;

    for t in tasks {
        if let Ok((lat_ms, res)) = t.await {
            match res {
                Ok((st, bytes)) => {
                    latencies.push(lat_ms);
                    *status_map.entry(st).or_insert(0) += 1;
                    total_bytes += bytes;
                    if (200..400).contains(&st) {
                        ok_count += 1;
                    } else {
                        err_count += 1;
                    }
                }
                Err(_) => err_count += 1,
            }
        }
    }

    let duration_ms = started.elapsed().as_millis().max(1) as u64;
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: f64| -> f64 {
        if latencies.is_empty() {
            return 0.0;
        }
        let idx = ((latencies.len() as f64 - 1.0) * p).round() as usize;
        latencies[idx.min(latencies.len() - 1)]
    };
    let avg_ms = if latencies.is_empty() {
        0.0
    } else {
        latencies.iter().sum::<f64>() / latencies.len() as f64
    };
    let mut status_counts: Vec<(u16, usize)> = status_map.into_iter().collect();
    status_counts.sort_by_key(|(s, _)| *s);

    Ok(HttpBenchReport {
        url: raw_url.trim().to_string(),
        method: method_up,
        concurrency: conc,
        total_requests: total,
        ok_count,
        err_count,
        duration_ms,
        qps: (total as f64) / (duration_ms as f64 / 1000.0),
        avg_ms,
        p50_ms: pct(0.50),
        p90_ms: pct(0.90),
        p99_ms: pct(0.99),
        max_ms: latencies.last().copied().unwrap_or(0.0),
        total_bytes,
        status_counts,
    })
}

// =========================================================================
// 3. Interactive WebSocket & SSE Debug Clients
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsClientMessage {
    pub direction: String,
    pub kind: String,
    pub payload: String,
    pub timestamp: String,
}

pub struct WsClientHandle {
    tx: mpsc::UnboundedSender<(u8, Vec<u8>)>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl WsClientHandle {
    pub fn send_text(&self, text: impl Into<String>) -> bool {
        self.tx.send((0x01, text.into().into_bytes())).is_ok()
    }

    pub fn send_ping(&self) -> bool {
        self.tx.send((0x09, b"ping".to_vec())).is_ok()
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

pub async fn connect_ws_client(
    raw_url: &str,
    proxy_addr: Option<SocketAddr>,
    messages: Arc<RwLock<Vec<WsClientMessage>>>,
) -> Result<WsClientHandle> {
    let url = Url::parse(raw_url.trim()).context("请输入 ws:// 或 wss:// 地址")?;
    let is_tls = url.scheme() == "wss";
    if !matches!(url.scheme(), "ws" | "wss") {
        bail!("WebSocket URL 必须以 ws:// 或 wss:// 开头");
    }
    let host = url.host_str().context("URL 缺少主机名")?.to_string();
    let port = url.port().unwrap_or(if is_tls { 443 } else { 80 });
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let stream = connect_tcp_maybe_proxy(proxy_addr, &host, port, true).await?;
    let (tx, rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key = B64.encode(nanos.to_le_bytes());
    let host_hdr = if (!is_tls && port == 80) || (is_tls && port == 443) {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        path, host_hdr, key
    );

    if is_tls {
        let conn = build_tls_connector();
        let sni = ServerName::try_from(host)?;
        let mut tls = conn.connect(sni, stream).await?;
        tls.write_all(req.as_bytes()).await?;
        let leftover = complete_ws_client_handshake(&mut tls).await?;
        let task = tokio::spawn(run_ws_client_loop(tls, leftover, rx, shutdown_rx, messages));
        Ok(WsClientHandle {
            tx,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes()).await?;
        let leftover = complete_ws_client_handshake(&mut tcp).await?;
        let task = tokio::spawn(run_ws_client_loop(tcp, leftover, rx, shutdown_rx, messages));
        Ok(WsClientHandle {
            tx,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }
}

async fn complete_ws_client_handshake<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let end = loop {
        let n = tokio::time::timeout(Duration::from_secs(6), s.read(&mut tmp)).await??;
        if n == 0 {
            bail!("WebSocket handshake closed by server");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    if !head.contains("101") {
        bail!(
            "WebSocket 握手失败: {}",
            head.lines().next().unwrap_or("")
        );
    }
    Ok(buf[end..].to_vec())
}

async fn run_ws_client_loop<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    leftover: Vec<u8>,
    mut rx: mpsc::UnboundedReceiver<(u8, Vec<u8>)>,
    mut shutdown_rx: oneshot::Receiver<()>,
    messages: Arc<RwLock<Vec<WsClientMessage>>>,
) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut dec = WsFrameDecoder::new(WsDirection::ServerToClient);
    let push_msg = |dir: &str, kind: &str, payload: String| {
        if let Ok(mut g) = messages.write() {
            if g.len() >= 200 {
                g.remove(0);
            }
            g.push(WsClientMessage {
                direction: dir.into(),
                kind: kind.into(),
                payload,
                timestamp: Local::now().format("%H:%M:%S").to_string(),
            });
        }
    };
    push_msg("SYS", "INFO", "WebSocket 已连接".into());
    if !leftover.is_empty() {
        for f in dec.push(&leftover) {
            push_msg("IN", &f.opcode, f.payload_preview);
        }
    }
    let mut buf = [0u8; 4096];
    let mut mask_seq = 1u32;
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                push_msg("SYS", "CLOSE", "客户端已断开".into());
                break;
            }
            outgoing = rx.recv() => {
                let Some((opcode, payload)) = outgoing else { break; };
                mask_seq = mask_seq.wrapping_mul(1664525).wrapping_add(1013904223);
                let frame = encode_ws_frame(opcode, &payload, Some(mask_seq.to_be_bytes()));
                if wr.write_all(&frame).await.is_err() {
                    push_msg("SYS", "ERR", "发送失败：连接已断开".into());
                    break;
                }
                let kind = if opcode == 0x09 { "PING" } else { "TEXT" };
                push_msg("OUT", kind, String::from_utf8_lossy(&payload).to_string());
            }
            incoming = rd.read(&mut buf) => {
                match incoming {
                    Ok(0) | Err(_) => {
                        push_msg("SYS", "CLOSE", "服务端已关闭连接".into());
                        break;
                    }
                    Ok(n) => {
                        for f in dec.push(&buf[..n]) {
                            let is_ping = f.opcode.eq_ignore_ascii_case("ping");
                            let preview = f.payload_preview.clone();
                            push_msg("IN", &f.opcode, f.payload_preview);
                            if is_ping {
                                mask_seq = mask_seq.wrapping_mul(1664525).wrapping_add(1013904223);
                                let pong = encode_ws_frame(0x0a, preview.as_bytes(), Some(mask_seq.to_be_bytes()));
                                let _ = wr.write_all(&pong).await;
                            }
                        }
                    }
                }
            }
        }
    }
}

pub struct SseClientHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl SseClientHandle {
    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

pub async fn connect_sse_client(
    raw_url: &str,
    proxy_addr: Option<SocketAddr>,
    events: Arc<RwLock<Vec<SseEvent>>>,
) -> Result<SseClientHandle> {
    let url = Url::parse(raw_url.trim()).context("SSE URL 格式无效")?;
    let is_https = url.scheme() == "https";
    let host = url.host_str().context("URL 缺少主机名")?.to_string();
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let req_target = if proxy_addr.is_some() && !is_https {
        raw_url.trim().to_string()
    } else {
        path
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\n\r\n",
        req_target, host
    );
    let stream = connect_tcp_maybe_proxy(proxy_addr, &host, port, is_https).await?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = if is_https {
        let conn = build_tls_connector();
        let sni = ServerName::try_from(host)?;
        let mut tls = conn.connect(sni, stream).await?;
        tls.write_all(req.as_bytes()).await?;
        tokio::spawn(async move {
            let mut buf = String::new();
            let mut tmp = [0u8; 4096];
            let mut stripped = false;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    r = tls.read(&mut tmp) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.push_str(&String::from_utf8_lossy(&tmp[..n]).replace("\r\n", "\n"));
                            if !stripped {
                                if let Some(pos) = buf.find("\n\n") {
                                    buf.drain(..pos + 2);
                                    stripped = true;
                                } else { continue; }
                            }
                            while let Some(end) = buf.find("\n\n") {
                                let chunk = buf[..end + 2].to_string();
                                buf.drain(..end + 2);
                                if let Ok(mut g) = events.write() {
                                    for ev in parse_sse_events(&chunk) {
                                        if g.len() >= 200 { g.remove(0); }
                                        g.push(ev);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes()).await?;
        tokio::spawn(async move {
            let mut buf = String::new();
            let mut tmp = [0u8; 4096];
            let mut stripped = false;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    r = tcp.read(&mut tmp) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.push_str(&String::from_utf8_lossy(&tmp[..n]).replace("\r\n", "\n"));
                            if !stripped {
                                if let Some(pos) = buf.find("\n\n") {
                                    buf.drain(..pos + 2);
                                    stripped = true;
                                } else { continue; }
                            }
                            while let Some(end) = buf.find("\n\n") {
                                let chunk = buf[..end + 2].to_string();
                                buf.drain(..end + 2);
                                if let Ok(mut g) = events.write() {
                                    for ev in parse_sse_events(&chunk) {
                                        if g.len() >= 200 { g.remove(0); }
                                        g.push(ev);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })
    };
    Ok(SseClientHandle {
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

// =========================================================================
// 4. Local Webhook Receiver & LAN Static File Server
// =========================================================================

#[derive(Debug, Clone)]
pub enum LocalServerMode {
    Webhook { status: u16, response_body: String },
    StaticDir { root: PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookHit {
    pub id: u64,
    pub timestamp: String,
    pub method: String,
    pub path: String,
    pub remote_addr: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub struct LocalServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

pub async fn start_local_http_server(
    bind_addr: SocketAddr,
    mode: LocalServerMode,
    hits: Arc<RwLock<Vec<WebhookHit>>>,
) -> Result<LocalServerHandle> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind local server on {}", bind_addr))?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let seq = Arc::new(AtomicU64::new(1));
    let mode_arc = Arc::new(mode);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { continue; };
                    let m = Arc::clone(&mode_arc);
                    let h = Arc::clone(&hits);
                    let sq = Arc::clone(&seq);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: http::Request<Incoming>| {
                            let mode = Arc::clone(&m);
                            let hits = Arc::clone(&h);
                            let seq = Arc::clone(&sq);
                            async move {
                                Ok::<_, hyper::Error>(handle_local_srv_req(req, peer, mode, hits, seq).await)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok(LocalServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_local_srv_req(
    req: http::Request<Incoming>,
    peer: SocketAddr,
    mode: Arc<LocalServerMode>,
    hits: Arc<RwLock<Vec<WebhookHit>>>,
    seq: Arc<AtomicU64>,
) -> Response<Full<Bytes>> {
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).chars().take(4096).collect();
    let id = seq.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = hits.write() {
        if g.len() >= 200 {
            g.remove(0);
        }
        g.push(WebhookHit {
            id,
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            method: method.clone(),
            path: path.clone(),
            remote_addr: peer.to_string(),
            headers,
            body: body_str,
        });
    }

    match mode.as_ref() {
        LocalServerMode::Webhook {
            status,
            response_body,
        } => Response::builder()
            .status(StatusCode::from_u16(*status).unwrap_or(StatusCode::OK))
            .header("content-type", "application/json; charset=utf-8")
            .header("x-netprism-webhook-id", id.to_string())
            .body(Full::new(Bytes::from(response_body.clone())))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        LocalServerMode::StaticDir { root } => serve_static_path(root, &path),
    }
}

fn serve_static_path(root: &Path, raw_path: &str) -> Response<Full<Bytes>> {
    let clean_path = raw_path.split('?').next().unwrap_or("/").trim_start_matches('/');
    let Ok(canon_root) = root.canonicalize() else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"Root directory not found")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    };
    let candidate = canon_root.join(clean_path);
    let Ok(canon_target) = candidate.canonicalize() else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"File not found")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    };
    // Prevent directory traversal attacks.
    if !canon_target.starts_with(&canon_root) {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::from_static(b"Forbidden")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }
    if canon_target.is_dir() {
        let mut html = String::from("<html><body style='font-family:system-ui;padding:24px'><h2>NetPrism 文件共享</h2><ul>");
        if let Ok(rd) = std::fs::read_dir(&canon_target) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let href = if clean_path.is_empty() {
                    format!("/{}", name)
                } else {
                    format!("/{}/{}", clean_path.trim_end_matches('/'), name)
                };
                let suffix = if ent.path().is_dir() { "/" } else { "" };
                html.push_str(&format!("<li><a href='{}'>{}{}</a></li>", href, name, suffix));
            }
        }
        html.push_str("</ul></body></html>");
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Full::new(Bytes::from(html)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }
    match std::fs::read(&canon_target) {
        Ok(bytes) => {
            let ext = canon_target
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ct = match ext.as_str() {
                "html" | "htm" => "text/html; charset=utf-8",
                "json" => "application/json",
                "txt" | "log" | "md" => "text/plain; charset=utf-8",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "pdf" => "application/pdf",
                _ => "application/octet-stream",
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", ct)
                .body(Full::new(Bytes::from(bytes)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        Err(_) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from_static(b"Failed to read file")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
    }
}

// =========================================================================
// 5. IPv4/IPv6 CIDR Calculator & RDAP / WHOIS Intel
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CidrCalcResult {
    pub input: String,
    pub family: String,
    pub network: String,
    pub broadcast: String,
    pub first_host: String,
    pub last_host: String,
    pub netmask: String,
    pub wildcard: String,
    pub prefix: u8,
    pub host_count: String,
    pub is_private: bool,
}

pub fn calculate_cidr(input: &str) -> Result<CidrCalcResult> {
    let clean = input.trim();
    let (ip_s, pfx_opt) = match clean.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim().parse::<u8>().context("前缀长度无效")?)),
        None => (clean, None),
    };
    let ip: IpAddr = ip_s.parse().context("请输入合法 IPv4/IPv6 地址或 CIDR")?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = pfx_opt.unwrap_or(32);
            if prefix > 32 {
                bail!("IPv4 前缀必须为 0..=32");
            }
            let addr_u = u32::from(v4);
            let mask_u = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let wildcard_u = !mask_u;
            let net_u = addr_u & mask_u;
            let bcast_u = net_u | wildcard_u;
            let total_addrs = 1u64 << (32 - prefix);
            let (first_u, last_u, usable) = if prefix == 32 {
                (net_u, net_u, 1u64)
            } else if prefix == 31 {
                (net_u, bcast_u, 2u64)
            } else {
                (net_u + 1, bcast_u - 1, total_addrs.saturating_sub(2))
            };
            Ok(CidrCalcResult {
                input: format!("{}/{}", v4, prefix),
                family: "IPv4".into(),
                network: Ipv4Addr::from(net_u).to_string(),
                broadcast: Ipv4Addr::from(bcast_u).to_string(),
                first_host: Ipv4Addr::from(first_u).to_string(),
                last_host: Ipv4Addr::from(last_u).to_string(),
                netmask: Ipv4Addr::from(mask_u).to_string(),
                wildcard: Ipv4Addr::from(wildcard_u).to_string(),
                prefix,
                host_count: usable.to_string(),
                is_private: Ipv4Addr::from(net_u).is_private() || Ipv4Addr::from(net_u).is_loopback(),
            })
        }
        IpAddr::V6(v6) => {
            let prefix = pfx_opt.unwrap_or(128);
            if prefix > 128 {
                bail!("IPv6 前缀必须为 0..=128");
            }
            let addr_u = u128::from(v6);
            let mask_u = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            let wildcard_u = !mask_u;
            let net_u = addr_u & mask_u;
            let end_u = net_u | wildcard_u;
            let host_count = if prefix == 128 {
                "1".to_string()
            } else {
                format!("2^{}", 128 - prefix)
            };
            Ok(CidrCalcResult {
                input: format!("{}/{}", v6, prefix),
                family: "IPv6".into(),
                network: Ipv6Addr::from(net_u).to_string(),
                broadcast: Ipv6Addr::from(end_u).to_string(),
                first_host: Ipv6Addr::from(net_u).to_string(),
                last_host: Ipv6Addr::from(end_u).to_string(),
                netmask: format!("/{}", prefix),
                wildcard: Ipv6Addr::from(wildcard_u).to_string(),
                prefix,
                host_count,
                is_private: Ipv6Addr::from(net_u).is_loopback(),
            })
        }
    }
}

pub fn check_ip_in_cidr(ip_str: &str, cidr_str: &str) -> Result<bool> {
    let ip: IpAddr = ip_str.trim().parse().context("待检测 IP 格式无效")?;
    let (net_s, pfx_s) = cidr_str.trim().split_once('/').context("CIDR 需含 /前缀")?;
    let net: IpAddr = net_s.trim().parse().context("CIDR 网络地址无效")?;
    let pfx: u8 = pfx_s.trim().parse().context("CIDR 前缀无效")?;
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if pfx <= 32 => {
            let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
            Ok((u32::from(a) & mask) == (u32::from(b) & mask))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if pfx <= 128 => {
            let mask = if pfx == 0 { 0 } else { u128::MAX << (128 - pfx) };
            Ok((u128::from(a) & mask) == (u128::from(b) & mask))
        }
        _ => Ok(false),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdapResult {
    pub query: String,
    pub kind: String,
    pub handle: String,
    pub name: String,
    pub country: String,
    pub status: String,
    pub raw_summary: String,
}

pub async fn lookup_rdap(query: &str, proxy_addr: Option<SocketAddr>) -> Result<RdapResult> {
    let q = query.trim();
    let is_ip = q.parse::<IpAddr>().is_ok();
    let kind = if is_ip { "ip" } else { "domain" };
    let path = format!("/{}/{}", kind, q);
    let tcp = connect_tcp_maybe_proxy(proxy_addr, "rdap.org", 443, true).await?;
    let conn = build_tls_connector();
    let sni = ServerName::try_from("rdap.org".to_string())?;
    let mut tls = conn.connect(sni, tcp).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: rdap.org\r\nAccept: application/rdap+json\r\nUser-Agent: NetPrism/1.1\r\nConnection: close\r\n\r\n",
        path
    );
    tls.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(6), tls.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 256 * 1024 {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    let (head, raw_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_ref(), ""));
    let body = decode_chunked_body_if_needed(head, raw_body);
    // Follow 302 redirect from rdap.org to authoritative RIR/registry once.
    let final_body = if head.contains(" 302") || head.contains(" 301") {
        if let Some(loc) = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        }) {
            fetch_rdap_url(&loc, proxy_addr).await.unwrap_or_else(|_| body.to_string())
        } else {
            body.to_string()
        }
    } else {
        body.to_string()
    };

    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&final_body) {
        let handle = v["handle"].as_str().unwrap_or("-").to_string();
        let name = v["name"]
            .as_str()
            .or_else(|| v["ldhName"].as_str())
            .unwrap_or("-")
            .to_string();
        let country = v["country"].as_str().unwrap_or("-").to_string();
        let status = v["status"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "-".into());
        let raw_summary = serde_json::to_string_pretty(&v)
            .unwrap_or_default()
            .chars()
            .take(1200)
            .collect();
        Ok(RdapResult {
            query: q.to_string(),
            kind: kind.to_uppercase(),
            handle,
            name,
            country,
            status,
            raw_summary,
        })
    } else {
        Ok(RdapResult {
            query: q.to_string(),
            kind: kind.to_uppercase(),
            handle: "-".into(),
            name: "-".into(),
            country: "-".into(),
            status: "非 JSON 响应".into(),
            raw_summary: final_body.chars().take(800).collect(),
        })
    }
}

async fn fetch_rdap_url(raw_url: &str, proxy_addr: Option<SocketAddr>) -> Result<String> {
    let url = Url::parse(raw_url)?;
    let host = url.host_str().context("no host")?.to_string();
    let port = url.port().unwrap_or(443);
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let tcp = connect_tcp_maybe_proxy(proxy_addr, &host, port, true).await?;
    let conn = build_tls_connector();
    let sni = ServerName::try_from(host.clone())?;
    let mut tls = conn.connect(sni, tcp).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/rdap+json,application/json\r\nConnection: close\r\n\r\n",
        path, host
    );
    tls.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(6), tls.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 256 * 1024 {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    Ok(raw
        .split_once("\r\n\r\n")
        .map(|(h, b)| decode_chunked_body_if_needed(h, b))
        .unwrap_or_default())
}

// =========================================================================
// 6. LAN Host Discovery & Wake-on-LAN (arp-scan + etherwake)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanHostInfo {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub open_ports: Vec<u16>,
}

pub fn lookup_mac_vendor(mac: &str) -> &'static str {
    let norm: String = mac
        .split([':', '-'])
        .take(3)
        .map(|p| format!("{:0>2}", p.to_ascii_uppercase()))
        .collect::<Vec<_>>()
        .join(":");
    match norm.as_str() {
        "00:1C:42" => "Parallels",
        "00:0C:29" | "00:50:56" => "VMware",
        "08:00:27" => "VirtualBox",
        "DC:A6:32" | "B8:27:EB" | "E4:5F:01" => "Raspberry Pi",
        "F0:18:98" | "AC:DE:48" | "3C:22:FB" | "D0:81:7A" | "A4:83:E7" => "Apple",
        "00:11:32" | "90:09:D0" => "Synology NAS",
        "24:5E:BE" | "00:08:9B" => "QNAP NAS",
        "50:C7:BF" | "C0:25:E9" | "B0:BE:76" => "TP-Link",
        "74:AC:B9" | "FC:EC:DA" => "Ubiquiti",
        "64:64:4A" | "28:6C:07" | "50:64:2B" => "Xiaomi",
        "04:D9:F5" | "A8:5E:45" => "ASUS",
        "18:C0:4D" | "B4:2E:99" => "Gigabyte",
        _ => "Unknown",
    }
}

pub async fn discover_lan_hosts() -> Vec<LanHostInfo> {
    let entries = tokio::task::spawn_blocking(parse_os_arp_table)
        .await
        .unwrap_or_default();
    let ports = [22u16, 80, 443, 445, 3389, 5000, 8080];
    let mut handles = Vec::new();
    for (ip, mac) in entries.into_iter().take(48) {
        handles.push(tokio::spawn(async move {
            let mut open = Vec::new();
            let mut p_tasks = Vec::new();
            for p in ports {
                let ip_c = ip.clone();
                p_tasks.push(tokio::spawn(async move {
                    let ok = tokio::time::timeout(
                        Duration::from_millis(300),
                        TcpStream::connect((ip_c.as_str(), p)),
                    )
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
                    ok.then_some(p)
                }));
            }
            for pt in p_tasks {
                if let Ok(Some(p)) = pt.await {
                    open.push(p);
                }
            }
            open.sort();
            LanHostInfo {
                vendor: lookup_mac_vendor(&mac).to_string(),
                ip,
                mac,
                open_ports: open,
            }
        }));
    }
    let mut hosts = Vec::new();
    for h in handles {
        if let Ok(info) = h.await {
            hosts.push(info);
        }
    }
    hosts
}

fn parse_os_arp_table() -> Vec<(String, String)> {
    let Ok(out) = std::process::Command::new("arp").arg("-a").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for tok in line.split_whitespace() {
            let clean = tok.trim_matches(['(', ')', ',']);
            if ip.is_none() && clean.parse::<Ipv4Addr>().is_ok() {
                ip = Some(clean.to_string());
            } else if mac.is_none()
                && (clean.matches(':').count() == 5 || clean.matches('-').count() == 5)
            {
                let norm = clean
                    .split([':', '-'])
                    .map(|s| format!("{:0>2}", s.to_ascii_uppercase()))
                    .collect::<Vec<_>>()
                    .join(":");
                if norm != "FF:FF:FF:FF:FF:FF" && norm != "00:00:00:00:00:00" {
                    mac = Some(norm);
                }
            }
        }
        if let (Some(i), Some(m)) = (ip, mac) {
            if !entries.iter().any(|(ei, _)| ei == &i) {
                entries.push((i, m));
            }
        }
    }
    entries
}

pub fn build_wol_magic_packet(mac: &str) -> Result<[u8; 102]> {
    let parts: Vec<&str> = mac
        .trim()
        .split([':', '-', '.'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 6 {
        bail!("MAC 地址格式无效，示例: AA:BB:CC:DD:EE:FF");
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(p, 16).with_context(|| format!("无效 MAC 字节: {}", p))?;
    }
    let mut pkt = [0xffu8; 102];
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&bytes);
    }
    Ok(pkt)
}

pub fn send_wake_on_lan(mac: &str, broadcast_ip: &str, port: u16) -> Result<String> {
    let pkt = build_wol_magic_packet(mac)?;
    let bcast = if broadcast_ip.trim().is_empty() {
        "255.255.255.255"
    } else {
        broadcast_ip.trim()
    };
    let target: SocketAddr = format!("{}:{}", bcast, if port == 0 { 9 } else { port })
        .parse()
        .context("广播地址无效")?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.send_to(&pkt, target)?;
    Ok(format!("已向 {} 发送 Wake-on-LAN 唤醒魔术包 (MAC {})", target, mac.trim()))
}

// =========================================================================
// 7. Exit IP / ASN / Residential vs IDC Intelligence Probe
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeIpIntel {
    pub ip: String,
    pub country_code: String,
    pub ip_type: String,
    pub isp_org: String,
    pub hosting: bool,
    pub mobile: bool,
    pub proxy: bool,
}

fn shorten_isp_name(isp: &str, org: &str) -> String {
    let raw = if !isp.trim().is_empty() { isp } else { org };
    let u = raw.to_ascii_uppercase();
    for (pat, short) in [
        ("AMAZON", "AWS"),
        ("GOOGLE", "GCP"),
        ("MICROSOFT", "Azure"),
        ("CLOUDFLARE", "Cloudflare"),
        ("ORACLE", "Oracle"),
        ("DIGITALOCEAN", "DO"),
        ("VULTR", "Vultr"),
        ("HETZNER", "Hetzner"),
        ("LINODE", "Linode"),
        ("AKAMAI", "Akamai"),
        ("DMIT", "DMIT"),
        ("BANDWAGON", "BWG"),
        ("IT7", "BWG"),
        ("OVH", "OVH"),
        ("ALIBABA", "Aliyun"),
        ("TENCENT", "Tencent"),
        ("HONG KONG TELECOM", "HKT"),
        ("HKT", "HKT"),
        ("HKBN", "HKBN"),
        ("CHUNGHWA", "Hinet"),
        ("HINET", "Hinet"),
        ("SOFTBANK", "SoftBank"),
        ("NTT", "NTT"),
        ("KDDI", "KDDI"),
        ("AT&T", "AT&T"),
        ("COMCAST", "Comcast"),
        ("VERIZON", "Verizon"),
        ("STARHUB", "StarHub"),
        ("SINGTEL", "Singtel"),
        ("MISAKA", "Misaka"),
    ] {
        if u.contains(pat) {
            return short.to_string();
        }
    }
    let words: Vec<&str> = raw.split_whitespace().take(2).collect();
    if words.is_empty() {
        "ISP".into()
    } else {
        words.join(" ").trim_matches(',').to_string()
    }
}

/// Probes the live exit IP through `proxy_addr` (HTTP CONNECT / plain HTTP proxy) or directly,
/// returning residential vs IDC classification and shortened ISP/cloud vendor label.
pub async fn probe_exit_ip_intel(proxy_addr: Option<SocketAddr>) -> Result<NodeIpIntel> {
    let req_host = "ip-api.com";
    let mut stream = match proxy_addr {
        Some(p) => tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(p))
            .await
            .context("连接代理超时")??,
        None => tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((req_host, 80u16)))
            .await
            .context("连接 IP 检测服务超时")??,
    };
    let uri = if proxy_addr.is_some() {
        "http://ip-api.com/json/?fields=status,countryCode,isp,org,as,hosting,proxy,mobile,query"
    } else {
        "/json/?fields=status,countryCode,isp,org,as,hosting,proxy,mobile,query"
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: ip-api.com\r\nUser-Agent: NetPrism/2.0\r\nConnection: close\r\n\r\n",
        uri
    );
    tokio::time::timeout(Duration::from_secs(6), stream.write_all(req.as_bytes()))
        .await
        .context("写入 IP 情报请求超时")??;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let Ok(Ok(n)) = tokio::time::timeout(deadline - now, stream.read(&mut tmp)).await else {
            break;
        };
        if n == 0 || buf.len() > 64 * 1024 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr_str = String::from_utf8_lossy(&buf[..pos]);
            let body_bytes = &buf[pos + 4..];
            if let Some(cl) = hdr_str.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
            }) {
                if body_bytes.len() >= cl {
                    break;
                }
            } else if body_bytes.windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    let Some((hdr, body_raw)) = raw.split_once("\r\n\r\n") else {
        bail!("IP 情报接口返回格式无效");
    };
    let status_code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code == 429 {
        bail!("IP 情报接口触发限流 (HTTP 429)，请稍后再试");
    }
    if !(200..300).contains(&status_code) {
        bail!("IP 情报接口返回 HTTP {}", status_code);
    }
    let body = decode_chunked_body_if_needed(hdr, body_raw);
    let v: serde_json::Value = serde_json::from_str(&body).context("解析 IP 情报 JSON 失败")?;
    if v.get("status").and_then(|x| x.as_str()) != Some("success") {
        let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("未知错误");
        bail!("IP 情报查询未成功: {}", msg);
    }
    let hosting = v.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false);
    let mobile = v.get("mobile").and_then(|x| x.as_bool()).unwrap_or(false);
    let proxy = v.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false);
    let isp = v.get("isp").and_then(|x| x.as_str()).unwrap_or("");
    let org = v.get("org").and_then(|x| x.as_str()).unwrap_or("");
    let ip_type = if hosting {
        "IDC"
    } else if mobile {
        "移动家宽"
    } else if !proxy {
        "家宽"
    } else {
        "机房/代理"
    }
    .to_string();

    Ok(NodeIpIntel {
        ip: v.get("query").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        country_code: v
            .get("countryCode")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        ip_type,
        isp_org: shorten_isp_name(isp, org),
        hosting,
        mobile,
        proxy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_calc_and_match_ipv4_ipv6() {
        let c4 = calculate_cidr("192.168.10.42/24").unwrap();
        assert_eq!(c4.network, "192.168.10.0");
        assert_eq!(c4.broadcast, "192.168.10.255");
        assert_eq!(c4.first_host, "192.168.10.1");
        assert_eq!(c4.last_host, "192.168.10.254");
        assert_eq!(c4.host_count, "254");
        assert!(c4.is_private);
        assert!(check_ip_in_cidr("192.168.10.99", "192.168.10.0/24").unwrap());
        assert!(!check_ip_in_cidr("192.168.11.1", "192.168.10.0/24").unwrap());

        let c6 = calculate_cidr("2001:db8::1/64").unwrap();
        assert_eq!(c6.family, "IPv6");
        assert_eq!(c6.network, "2001:db8::");
        assert!(check_ip_in_cidr("2001:db8::abcd", "2001:db8::/64").unwrap());
    }

    #[test]
    fn builds_valid_wol_packet_and_vendor_lookup() {
        let pkt = build_wol_magic_packet("dc:a6:32:11:22:33").unwrap();
        assert_eq!(pkt.len(), 102);
        assert!(pkt[0..6].iter().all(|&b| b == 0xff));
        assert_eq!(&pkt[6..12], &[0xdc, 0xa6, 0x32, 0x11, 0x22, 0x33]);
        assert_eq!(&pkt[96..102], &[0xdc, 0xa6, 0x32, 0x11, 0x22, 0x33]);
        assert_eq!(lookup_mac_vendor("dc:a6:32:11:22:33"), "Raspberry Pi");
        assert_eq!(lookup_mac_vendor("00:11:32:aa:bb:cc"), "Synology NAS");
    }

    #[test]
    fn audits_security_headers_and_rtt_stats() {
        let (score, checks) = audit_security_headers(
            &[
                ("Strict-Transport-Security".into(), "max-age=31536000".into()),
                ("Content-Security-Policy".into(), "default-src 'self'".into()),
                ("X-Frame-Options".into(), "DENY".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
            ],
            true,
        );
        assert_eq!(score, 100);
        assert!(checks.iter().all(|(_, ok, _)| *ok));

        let (loss, avg, min, max, jitter) = compute_rtt_stats(4, &[10.0, 20.0, 30.0]);
        assert!((loss - 25.0).abs() < 0.01);
        assert_eq!(avg, Some(20.0));
        assert_eq!(min, Some(10.0));
        assert_eq!(max, Some(30.0));
        assert_eq!(jitter, 10.0);
    }

    #[tokio::test]
    async fn live_local_webhook_and_static_server_e2e() {
        let hits = Arc::new(RwLock::new(Vec::new()));
        let wh = start_local_http_server(
            "127.0.0.1:0".parse().unwrap(),
            LocalServerMode::Webhook {
                status: 201,
                response_body: r#"{"received":true}"#.into(),
            },
            Arc::clone(&hits),
        )
        .await
        .unwrap();

        let mut c = TcpStream::connect(wh.local_addr()).await.unwrap();
        c.write_all(b"POST /hook?src=ci HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"ok\":1}\n").await.unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("201 Created"));
        assert!(resp.contains("received"));
        assert_eq!(hits.read().unwrap().len(), 1);
        assert_eq!(hits.read().unwrap()[0].path, "/hook?src=ci");

        let wf = inspect_http_waterfall(&format!("http://{}/hook", wh.local_addr()), None)
            .await
            .unwrap();
        assert_eq!(wf.status, 201);

        let bench = run_http_benchmark(&format!("http://{}/hook", wh.local_addr()), "GET", 4, 12, None)
            .await
            .unwrap();
        assert_eq!(bench.ok_count, 12);
        assert_eq!(bench.err_count, 0);
        wh.stop();

        let tmp = std::env::temp_dir().join(format!("np-static-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        std::fs::write(tmp.join("hello.txt"), "hi-netprism").unwrap();
        let sf = start_local_http_server(
            "127.0.0.1:0".parse().unwrap(),
            LocalServerMode::StaticDir { root: tmp.clone() },
            Arc::new(RwLock::new(Vec::new())),
        )
        .await
        .unwrap();
        let mut cs = TcpStream::connect(sf.local_addr()).await.unwrap();
        cs.write_all(b"GET /hello.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut sr = String::new();
        cs.read_to_string(&mut sr).await.unwrap();
        assert!(sr.contains("hi-netprism"));
        sf.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn decodes_http11_chunked_json_body() {
        let headers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json";
        let chunked = "b;ext=1\r\n{\"hello\":\"w\r\n7\r\norld!\"}\r\n0\r\n\r\n";
        let decoded = decode_chunked_body_if_needed(headers, chunked);
        assert_eq!(decoded, "{\"hello\":\"world!\"}");
        let plain = decode_chunked_body_if_needed("HTTP/1.1 200 OK", "{\"ok\":1}");
        assert_eq!(plain, "{\"ok\":1}");
    }

    #[tokio::test]
    async fn live_ws_and_sse_crlf_client_e2e() {
        // 1. Minimal RFC 6455 echo server
        let ws_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_l.local_addr().unwrap();
        let ws_srv = tokio::spawn(async move {
            let (mut s, _) = ws_l.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n").await.unwrap();
            let mut dec = WsFrameDecoder::new(WsDirection::ClientToServer);
            if let Ok(n) = s.read(&mut buf).await {
                for f in dec.push(&buf[..n]) {
                    let echo = encode_ws_frame(0x01, f.payload_preview.as_bytes(), None);
                    let _ = s.write_all(&echo).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let ws_msgs = Arc::new(RwLock::new(Vec::new()));
        let wsh = connect_ws_client(&format!("ws://{}/echo", ws_addr), None, Arc::clone(&ws_msgs))
            .await
            .unwrap();
        assert!(wsh.send_text("hello-ws"));
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let g = ws_msgs.read().unwrap();
            assert!(
                g.iter().any(|m| m.direction == "IN" && m.payload == "hello-ws"),
                "expected WS echo, got: {:?}",
                *g
            );
        }
        wsh.stop();
        let _ = ws_srv.await;

        // 2. Minimal CRLF SSE server
        let sse_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_l.local_addr().unwrap();
        let sse_srv = tokio::spawn(async move {
            let (mut s, _) = sse_l.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: token\r\ndata: {\"t\":\"hi\"}\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let sse_evs = Arc::new(RwLock::new(Vec::new()));
        let sseh = connect_sse_client(&format!("http://{}/stream", sse_addr), None, Arc::clone(&sse_evs))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let g = sse_evs.read().unwrap();
            assert_eq!(g.len(), 1, "expected 1 CRLF SSE event, got: {:?}", *g);
            assert_eq!(g[0].event, "token");
            assert!(g[0].data.contains("hi"));
        }
        sseh.stop();
        let _ = sse_srv.await;
    }
}
