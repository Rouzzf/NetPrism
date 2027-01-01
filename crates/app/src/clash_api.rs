use anyhow::Result;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct ActiveConnection {
    pub id: String,
    pub source_ip: String,
    pub source_port: u16,
    pub destination_ip: String,
    pub host: String,
    pub port: String,
    pub network: String,
    pub process: String,
    pub process_path: String,
    pub rule: String,
    pub chains: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionsSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ActiveConnection>,
}

pub async fn fetch_connections(controller_addr: &str) -> Result<ConnectionsSnapshot> {
    let tcp = tokio::time::timeout(
        Duration::from_millis(800),
        TcpStream::connect(controller_addr),
    )
    .await??;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/connections")
        .header("host", controller_addr)
        .header("connection", "close")
        .body(Empty::<hyper::body::Bytes>::new())?;

    let resp = sender.send_request(req).await?;
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json: Value = serde_json::from_slice(&bytes)?;

    let upload_total = json["uploadTotal"].as_u64().unwrap_or(0);
    let download_total = json["downloadTotal"].as_u64().unwrap_or(0);
    let mut connections = Vec::new();

    if let Some(arr) = json["connections"].as_array() {
        for item in arr {
            let meta = &item["metadata"];
            let source_ip = meta["sourceIP"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string();
            let source_port = meta["sourcePort"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
                .or_else(|| meta["sourcePort"].as_u64().map(|v| v as u16))
                .unwrap_or(0);
            let destination_ip = meta["destinationIP"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let host = meta["host"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| meta["destinationIP"].as_str())
                .unwrap_or("-")
                .to_string();
            let port = meta["destinationPort"].as_str().unwrap_or("-").to_string();
            let network = meta["network"]
                .as_str()
                .unwrap_or("tcp")
                .to_ascii_uppercase();
            let process_path = meta["processPath"].as_str().unwrap_or("").to_string();
            let process = if !process_path.is_empty() {
                std::path::Path::new(&process_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| process_path.clone())
            } else {
                "System".into()
            };
            let rule = item["rule"].as_str().unwrap_or("FINAL").to_string();
            let chains = item["chains"]
                .as_array()
                .map(|c| {
                    c.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            connections.push(ActiveConnection {
                id: item["id"].as_str().unwrap_or("").to_string(),
                source_ip,
                source_port,
                destination_ip,
                host,
                port,
                network,
                process,
                process_path,
                rule,
                chains,
                upload_bytes: item["upload"].as_u64().unwrap_or(0),
                download_bytes: item["download"].as_u64().unwrap_or(0),
            });
        }
    }

    Ok(ConnectionsSnapshot {
        upload_total,
        download_total,
        connections,
    })
}

pub async fn close_connection(controller_addr: &str, id: Option<&str>) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let tcp = TcpStream::connect(controller_addr).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let uri = match id {
            Some(conn_id) => format!("/connections/{}", conn_id),
            None => "/connections".to_string(),
        };

        let req = Request::builder()
            .method("DELETE")
            .uri(&uri)
            .header("host", controller_addr)
            .header("connection", "close")
            .body(Empty::<hyper::body::Bytes>::new())?;

        let resp = sender.send_request(req).await?;
        if !resp.status().is_success() {
            anyhow::bail!("Clash API DELETE {} returned HTTP {}", uri, resp.status());
        }
        Ok(())
    })
    .await?
}

/// Switches an active `sing-box` selector policy group in real time via Clash API (zero connection drop).
pub async fn select_proxy_group_member(
    controller_addr: &str,
    group: &str,
    member: &str,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let tcp = TcpStream::connect(controller_addr).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let encoded_group = percent_encode_component(group);
        let uri = format!("/proxies/{}", encoded_group);
        let body = serde_json::json!({ "name": member }).to_string();

        let req = Request::builder()
            .method("PUT")
            .uri(&uri)
            .header("host", controller_addr)
            .header("content-type", "application/json")
            .header("connection", "close")
            .body(http_body_util::Full::new(hyper::body::Bytes::from(body)))?;

        let resp = sender.send_request(req).await?;
        if !resp.status().is_success() {
            anyhow::bail!("Clash API PUT {} returned HTTP {}", uri, resp.status());
        }
        Ok(())
    })
    .await?
}

fn percent_encode_component(input: &str) -> String {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{:02X}", b)
            }
        })
        .collect()
}

/// Parses `(is_https, host, port, path)` from an `http://` or `https://` URL for keep-alive Unified Delay testing.
fn parse_unified_delay_target(test_url: &str) -> (bool, String, u16, String) {
    let trimmed = test_url.trim();
    let (is_https, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return (false, "www.gstatic.com".to_string(), 80, "/generate_204".to_string());
    };
    let (hostport, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{}", p)),
        None => (rest, "/generate_204".to_string()),
    };
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_string(), port)
        } else {
            (hostport.trim_matches(['[', ']']).to_string(), default_port)
        }
    } else {
        (hostport.trim_matches(['[', ']']).to_string(), default_port)
    };
    if !host.is_empty() {
        (is_https, host, port, path)
    } else {
        (false, "www.gstatic.com".to_string(), 80, "/generate_204".to_string())
    }
}

/// Strictly validates an HTTP status code returned by a latency probe target.
/// For `/generate_204` endpoints, ONLY `204 No Content` counts as reachable (rejecting
/// hijack/error pages from domestic relays). Otherwise requires `200..400`.
fn is_valid_probe_status(path: &str, status: u16) -> bool {
    if path.contains("204") {
        status == 204
    } else {
        (200..400).contains(&status)
    }
}

async fn unified_delay_over_stream<S>(stream: &mut S, host: &str, path: &str) -> Result<u32>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let req1 = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: NetPrism/2.4\r\nConnection: keep-alive\r\n\r\n",
        path, host
    );
    stream.write_all(req1.as_bytes()).await?;

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("EOF during unified-delay warmup");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16384 {
            anyhow::bail!("warmup response header too large");
        }
    };
    let head1 = String::from_utf8_lossy(&buf[..header_end]);
    let status1 = head1
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !is_valid_probe_status(path, status1) {
        anyhow::bail!("warmup unexpected HTTP {}", status1);
    }
    let server_close = head1.lines().any(|l| {
        l.split_once(':')
            .map(|(k, v)| {
                k.trim().eq_ignore_ascii_case("connection")
                    && v.trim().eq_ignore_ascii_case("close")
            })
            .unwrap_or(false)
    });
    if server_close {
        // Server refused keep-alive; bail so caller retries a keep-alive endpoint
        // rather than returning a cold-handshake number masquerading as Unified Delay.
        anyhow::bail!("probe target closed connection on warmup");
    }
    let content_len = head1
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if content_len > 65536 {
        anyhow::bail!("warmup body too large for keep-alive probe");
    }
    let already = buf.len().saturating_sub(header_end);
    let mut remaining = content_len.saturating_sub(already);
    while remaining > 0 {
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await?;
        if n == 0 {
            anyhow::bail!("EOF draining warmup body");
        }
        remaining -= n;
    }

    // Request #2 on the exact same warm keep-alive tunnel = true Unified Delay RTT.
    let req2 = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: NetPrism/2.4\r\nConnection: close\r\n\r\n",
        path, host
    );
    let t2 = std::time::Instant::now();
    stream.write_all(req2.as_bytes()).await?;

    let mut buf2 = Vec::with_capacity(1024);
    let head2_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("EOF during unified-delay probe");
        }
        buf2.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf2.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf2.len() > 16384 {
            anyhow::bail!("probe response header too large");
        }
    };
    let rtt_ms = t2.elapsed().as_millis().max(1) as u32;
    let head2 = String::from_utf8_lossy(&buf2[..head2_end]);
    let status2 = head2
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !is_valid_probe_status(path, status2) {
        anyhow::bail!("probe unexpected HTTP {}", status2);
    }
    Ok(rtt_ms)
}

/// Measures true Clash/Mihomo-style **Unified Delay** over a single keep-alive HTTP/1.1 or
/// HTTPS stream routed through `mitm-egress-in` SOCKS5 with `auth_user = proxy_tag`.
/// Sends Request #1 to complete TCP + proxy (+ TLS) handshake, then times Request #2 on the
/// exact same tunnel so cold handshake overhead is eliminated.
pub async fn test_proxy_unified_delay(
    egress_socks_port: u16,
    proxy_tag: &str,
    test_url: &str,
    timeout_ms: u32,
) -> Result<u32> {
    if proxy_tag.len() > 255 {
        anyhow::bail!("proxy tag exceeds SOCKS5 username limit");
    }
    let (is_https, host, port, path) = parse_unified_delay_target(test_url);
    let total_timeout = Duration::from_millis(timeout_ms.max(1500) as u64);

    tokio::time::timeout(total_timeout, async move {
        let mut stream =
            socks5_connect_with_auth(egress_socks_port, proxy_tag, &host, port, total_timeout)
                .await?;
        if is_https {
            let connector = netprism_mitm::ca::client_tls_connector();
            let sni = rustls::pki_types::ServerName::try_from(host.clone())?;
            let mut tls = connector.connect(sni, stream).await?;
            unified_delay_over_stream(&mut tls, &host, &path).await
        } else {
            unified_delay_over_stream(&mut stream, &host, &path).await
        }
    })
    .await?
}

/// Runs a real end-to-end HTTP URL-Test delay check via `sing-box` Clash API
/// (`GET /proxies/{tag}/delay?url=...&timeout=...`). Works accurately for HY2/TUIC/WS/Reality.
pub async fn test_proxy_delay(
    controller_addr: &str,
    proxy_tag: &str,
    test_url: &str,
    timeout_ms: u32,
) -> Result<u32> {
    let tcp = tokio::time::timeout(
        Duration::from_millis(timeout_ms.max(1000) as u64 + 500),
        TcpStream::connect(controller_addr),
    )
    .await??;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!(
        "/proxies/{}/delay?url={}&timeout={}",
        percent_encode_component(proxy_tag),
        percent_encode_component(test_url),
        timeout_ms
    );
    let req = Request::builder()
        .method("GET")
        .uri(&uri)
        .header("host", controller_addr)
        .header("connection", "close")
        .body(Empty::<hyper::body::Bytes>::new())?;

    let resp = tokio::time::timeout(
        Duration::from_millis(timeout_ms.max(1000) as u64 + 1000),
        sender.send_request(req),
    )
    .await??;
    if !resp.status().is_success() {
        anyhow::bail!("HTTP {}", resp.status());
    }
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json: Value = serde_json::from_slice(&bytes)?;
    let delay = json["delay"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("no delay returned"))?;
    Ok(delay.max(1) as u32)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

/// Compact fixed-scale rate formatter (`0B`, `12K`, `3.4M`, `1.2G`) for menu bars & tight docks.
pub fn format_compact_rate(bps: u64) -> String {
    if bps < 1024 {
        format!("{}B", bps)
    } else if bps < 1024 * 1024 {
        format!("{}K", bps / 1024)
    } else if bps < 1024 * 1024 * 1024 {
        format!("{:.1}M", bps as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1}G", bps as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Fetches the live `now` selected outbound for every policy group via Clash API (`GET /proxies`).
pub async fn fetch_proxy_group_now(
    controller_addr: &str,
) -> Result<std::collections::HashMap<String, String>> {
    let tcp = tokio::time::timeout(
        Duration::from_millis(800),
        TcpStream::connect(controller_addr),
    )
    .await??;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/proxies")
        .header("host", controller_addr)
        .header("connection", "close")
        .body(Empty::<hyper::body::Bytes>::new())?;

    let resp = sender.send_request(req).await?;
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json: Value = serde_json::from_slice(&bytes)?;
    let mut map = std::collections::HashMap::new();
    if let Some(proxies) = json["proxies"].as_object() {
        for (tag, info) in proxies {
            if let Some(now) = info["now"].as_str().filter(|s| !s.is_empty()) {
                map.insert(tag.clone(), now.to_string());
            }
        }
    }
    Ok(map)
}

#[derive(Debug, Clone)]
pub struct ExitIpInfo {
    pub direct_ip: String,
    pub direct_ms: Option<u32>,
    pub proxy_ip: String,
    pub proxy_ms: Option<u32>,
    pub checked_at: String,
}

async fn query_ip_http(proxy_port: Option<u16>) -> Result<(String, u32)> {
    let start = std::time::Instant::now();
    let targets = [("api.ipify.org", "/"), ("ifconfig.me", "/ip")];
    for (host, path) in targets {
        let tcp_res = if let Some(port) = proxy_port {
            tokio::time::timeout(
                Duration::from_secs(4),
                TcpStream::connect(("127.0.0.1", port)),
            )
            .await
        } else {
            tokio::time::timeout(Duration::from_secs(4), TcpStream::connect((host, 80))).await
        };
        let Ok(Ok(tcp)) = tcp_res else {
            continue;
        };
        let Ok((mut sender, conn)) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
        else {
            continue;
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let uri = if proxy_port.is_some() {
            format!("http://{}{}", host, path)
        } else {
            path.to_string()
        };
        let Ok(req) = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("host", host)
            .header("user-agent", "curl/8.4.0")
            .header("connection", "close")
            .body(Empty::<hyper::body::Bytes>::new())
        else {
            continue;
        };
        let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(4), sender.send_request(req)).await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        if let Ok(body) = resp.into_body().collect().await {
            let ip = String::from_utf8_lossy(&body.to_bytes()).trim().to_string();
            if !ip.is_empty() && ip.len() <= 64 && !ip.contains('<') {
                return Ok((ip, start.elapsed().as_millis().max(1) as u32));
            }
        }
    }
    anyhow::bail!("{}", crate::i18n::t("查询超时"))
}

/// Checks direct and proxied outbound exit IP + RTT concurrently.
pub async fn check_exit_ip(proxy_port: Option<u16>) -> ExitIpInfo {
    let direct_fut = query_ip_http(None);
    let proxy_fut = async {
        match proxy_port {
            Some(p) => query_ip_http(Some(p)).await,
            None => Err(anyhow::anyhow!("{}", crate::i18n::t("代理未运行"))),
        }
    };
    let (d_res, p_res) = tokio::join!(direct_fut, proxy_fut);
    let (direct_ip, direct_ms) = match d_res {
        Ok((ip, ms)) => (ip, Some(ms)),
        Err(_) => (crate::i18n::t("不可达").into(), None),
    };
    let (proxy_ip, proxy_ms) = match p_res {
        Ok((ip, ms)) => (ip, Some(ms)),
        Err(e) => (e.to_string(), None),
    };
    ExitIpInfo {
        direct_ip,
        direct_ms,
        proxy_ip,
        proxy_ms,
        checked_at: chrono::Local::now().format("%H:%M:%S").to_string(),
    }
}

// =========================================================================
// Full Exit Lab Diagnostics (SOCKS5 Auth Direct/Proxy, Split Matrix, Speed)
// =========================================================================

#[derive(Debug, Clone, Default)]
pub struct EndpointExitDetail {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub asn_org: String,
    pub ip_type: String,
    pub rtt_ms: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EntryNodeDetail {
    pub server_host: String,
    pub server_port: u16,
    pub resolved_ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub isp_org: String,
    pub tcp_rtt_ms: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FullExitReport {
    pub direct: EndpointExitDetail,
    pub entry: Option<EntryNodeDetail>,
    pub proxy: EndpointExitDetail,
    pub route_archetype: String,
    pub checked_at: String,
    pub active_node: String,
    pub inbound_label: String,
    pub mode_label: String,
}

/// Classifies whether the active node is a domestic transit/IEPL relay, multi-hop relay, or direct exit.
pub fn classify_route_archetype(
    entry: Option<&EntryNodeDetail>,
    proxy: &EndpointExitDetail,
) -> String {
    let Some(e) = entry else {
        return "未知路径".to_string();
    };
    if e.error.is_some()
        || e.resolved_ip.is_empty()
        || proxy.error.is_some()
        || proxy.ip.is_empty()
        || proxy.ip == "-"
    {
        return "未知路径".to_string();
    }
    if e.resolved_ip == proxy.ip {
        return "直连落地 (Direct)".to_string();
    }
    if e.country_code.eq_ignore_ascii_case("CN")
        && !proxy.country_code.is_empty()
        && !proxy.country_code.eq_ignore_ascii_case("CN")
    {
        return "专线 / 中转 (IEPL/BGP)".to_string();
    }
    "多跳中转 (Multi-Hop)".to_string()
}

#[derive(Debug, Clone)]
pub struct SplitRouteTargetResult {
    pub name: String,
    pub host: String,
    pub category: &'static str,
    pub matched_rule: String,
    pub outbound_chain: String,
    pub status_code: Option<u16>,
    pub rtt_ms: Option<u32>,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SpeedTestResult {
    pub throughput_mbps: f64,
    pub throughput_mb_s: f64,
    pub bytes_downloaded: u64,
    pub ttfb_ms: u32,
    pub elapsed_ms: u32,
    pub node_tag: String,
    pub tested_at: String,
    pub error: Option<String>,
}

async fn socks5_connect_with_auth(
    socks_port: u16,
    auth_user: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await?;
        // Offer username/password (0x02) auth
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting[0] != 0x05 || greeting[1] != 0x02 {
            anyhow::bail!("SOCKS5 auth rejected");
        }
        let user_b = auth_user.as_bytes();
        let pass_b = b"np";
        if user_b.len() > 255 {
            anyhow::bail!("SOCKS5 username too long");
        }
        let mut auth = Vec::with_capacity(3 + user_b.len() + pass_b.len());
        auth.push(0x01);
        auth.push(user_b.len() as u8);
        auth.extend_from_slice(user_b);
        auth.push(pass_b.len() as u8);
        auth.extend_from_slice(pass_b);
        stream.write_all(&auth).await?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await?;
        if auth_resp[1] != 0x00 {
            anyhow::bail!("SOCKS5 auth failed");
        }
        let host_b = target_host.as_bytes();
        if host_b.len() > 255 {
            anyhow::bail!("target host too long");
        }
        let mut req = Vec::with_capacity(7 + host_b.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_b.len() as u8]);
        req.extend_from_slice(host_b);
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[1] != 0x00 {
            anyhow::bail!("SOCKS5 connect error code {}", head[1]);
        }
        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            _ => {}
        }
        Ok(stream)
    })
    .await?
}

async fn socks5_http_get_bytes(
    socks_port: Option<u16>,
    auth_user: &str,
    host: &str,
    port: u16,
    path: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>, u32)> {
    let start = std::time::Instant::now();
    let tcp = if let Some(sp) = socks_port {
        socks5_connect_with_auth(sp, auth_user, host, port, timeout).await?
    } else {
        tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??
    };
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host)
        .header("user-agent", "curl/8.4.0")
        .header("connection", "close")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = tokio::time::timeout(timeout, sender.send_request(req)).await??;
    let status = resp.status().as_u16();
    let body = tokio::time::timeout(timeout, resp.into_body().collect())
        .await??
        .to_bytes()
        .to_vec();
    let rtt = start.elapsed().as_millis().max(1) as u32;
    Ok((status, body, rtt))
}

async fn probe_endpoint_exit_detail(
    socks_port: Option<u16>,
    auth_user: &str,
) -> EndpointExitDetail {
    // Primary: ip-api.com (returns IP, country, countryCode, city, ISP, ASN, hosting flag)
    if let Ok((200, bytes, rtt)) = socks5_http_get_bytes(
        socks_port,
        auth_user,
        "ip-api.com",
        80,
        "/json/?fields=status,country,countryCode,city,isp,org,as,hosting,query",
        Duration::from_secs(5),
    )
    .await
    {
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if v["status"].as_str() == Some("success") {
                let ip = v["query"].as_str().unwrap_or("-").to_string();
                let country = v["country"].as_str().unwrap_or("").to_string();
                let country_code = v["countryCode"].as_str().unwrap_or("").to_string();
                let city = v["city"].as_str().unwrap_or("").to_string();
                let isp = v["isp"].as_str().unwrap_or("");
                let asn = v["as"].as_str().unwrap_or("");
                let org = v["org"].as_str().unwrap_or("");
                let asn_org = if !asn.is_empty() {
                    asn.to_string()
                } else if !org.is_empty() {
                    org.to_string()
                } else {
                    isp.to_string()
                };
                let is_hosting = v["hosting"].as_bool().unwrap_or(false);
                let ip_type = if is_hosting {
                    "IDC 机房".to_string()
                } else {
                    "家宽 / 住宅".to_string()
                };
                return EndpointExitDetail {
                    ip,
                    country,
                    country_code,
                    city,
                    asn_org,
                    ip_type,
                    rtt_ms: Some(rtt),
                    error: None,
                };
            }
        }
    }
    // Fallback: api.ipify.org
    match socks5_http_get_bytes(
        socks_port,
        auth_user,
        "api.ipify.org",
        80,
        "/",
        Duration::from_secs(4),
    )
    .await
    {
        Ok((200, bytes, rtt)) => {
            let ip = String::from_utf8_lossy(&bytes).trim().to_string();
            if !ip.is_empty() && ip.len() <= 64 && !ip.contains('<') {
                return EndpointExitDetail {
                    ip,
                    country: String::new(),
                    country_code: String::new(),
                    city: String::new(),
                    asn_org: String::new(),
                    ip_type: "未知".to_string(),
                    rtt_ms: Some(rtt),
                    error: None,
                };
            }
        }
        Err(e) => {
            return EndpointExitDetail {
                ip: "-".into(),
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
        _ => {}
    }
    EndpointExitDetail {
        ip: "-".into(),
        error: Some(crate::i18n::t("查询超时").into()),
        ..Default::default()
    }
}

async fn probe_entry_node_detail(
    server_host: String,
    server_port: u16,
    socks_port_direct: Option<u16>,
) -> EntryNodeDetail {
    let mut detail = EntryNodeDetail {
        server_host: server_host.clone(),
        server_port,
        ..Default::default()
    };
    let addr = match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((server_host.as_str(), server_port)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let collected: Vec<std::net::SocketAddr> = addrs.collect();
            collected
                .iter()
                .copied()
                .find(|a| a.is_ipv4())
                .or_else(|| collected.first().copied())
        }
        Ok(Err(e)) => {
            detail.error = Some(e.to_string());
            return detail;
        }
        Err(_) => {
            detail.error = Some("DNS 解析超时".into());
            return detail;
        }
    };
    let Some(sock_addr) = addr else {
        detail.error = Some("未解析到入口 IP".into());
        return detail;
    };
    detail.resolved_ip = sock_addr.ip().to_string();

    let tcp_start = std::time::Instant::now();
    if let Ok(Ok(_)) =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(sock_addr)).await
    {
        detail.tcp_rtt_ms = Some(tcp_start.elapsed().as_millis().max(1) as u32);
    }

    let path = format!(
        "/json/{}?fields=status,country,countryCode,city,isp,org,as,hosting,query",
        detail.resolved_ip
    );
    if let Ok((200, bytes, _)) = socks5_http_get_bytes(
        socks_port_direct,
        "DIRECT",
        "ip-api.com",
        80,
        &path,
        Duration::from_secs(4),
    )
    .await
    {
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if v["status"].as_str() == Some("success") {
                detail.country = v["country"].as_str().unwrap_or("").to_string();
                detail.country_code = v["countryCode"].as_str().unwrap_or("").to_string();
                detail.city = v["city"].as_str().unwrap_or("").to_string();
                let isp = v["isp"].as_str().unwrap_or("");
                let org = v["org"].as_str().unwrap_or("");
                let asn = v["as"].as_str().unwrap_or("");
                detail.isp_org = if !isp.is_empty() {
                    isp.to_string()
                } else if !org.is_empty() {
                    org.to_string()
                } else {
                    asn.to_string()
                };
            }
        }
    }
    detail
}

/// Runs a full 3-stage Direct / Entry (Ingress) / Proxy Exit diagnostic using `mitm-egress-in` SOCKS5 auth
/// so Direct truly bypasses even TUN + Global mode!
pub async fn run_full_exit_report(
    proxy_running: bool,
    egress_socks_port: u16,
    proxy_auth_user: String,
    active_node: String,
    entry_target: Option<(String, u16)>,
    inbound_label: String,
    mode_label: String,
) -> FullExitReport {
    let direct_socks = proxy_running.then_some(egress_socks_port);
    let direct_fut = if proxy_running {
        probe_endpoint_exit_detail(Some(egress_socks_port), "DIRECT")
    } else {
        probe_endpoint_exit_detail(None, "")
    };
    let entry_fut = async {
        match entry_target {
            Some((host, port)) if !host.trim().is_empty() && port > 0 => {
                Some(probe_entry_node_detail(host, port, direct_socks).await)
            }
            _ => None,
        }
    };
    let proxy_fut = async {
        if proxy_running {
            probe_endpoint_exit_detail(Some(egress_socks_port), &proxy_auth_user).await
        } else {
            EndpointExitDetail {
                ip: "-".into(),
                error: Some(crate::i18n::t("代理核心未启动").into()),
                ..Default::default()
            }
        }
    };
    let (direct, entry, proxy) = tokio::join!(direct_fut, entry_fut, proxy_fut);
    let route_archetype = classify_route_archetype(entry.as_ref(), &proxy);
    FullExitReport {
        direct,
        entry,
        proxy,
        route_archetype,
        checked_at: chrono::Local::now().format("%H:%M:%S").to_string(),
        active_node,
        inbound_label,
        mode_label,
    }
}

async fn http_probe_via_mixed(
    mixed_port: Option<u16>,
    host: &str,
    path: &str,
) -> Result<(u16, u32)> {
    let start = std::time::Instant::now();
    let timeout = Duration::from_secs(5);
    let tcp = if let Some(mp) = mixed_port {
        tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", mp))).await??
    } else {
        tokio::time::timeout(timeout, TcpStream::connect((host, 80))).await??
    };
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = if mixed_port.is_some() {
        format!("http://{}{}", host, path)
    } else {
        path.to_string()
    };
    let req = Request::builder()
        .method("HEAD")
        .uri(&uri)
        .header("host", host)
        .header("user-agent", "curl/8.4.0")
        .header("connection", "close")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = tokio::time::timeout(timeout, sender.send_request(req)).await??;
    Ok((
        resp.status().as_u16(),
        start.elapsed().as_millis().max(1) as u32,
    ))
}

/// Tests split-routing rule matching + live HTTP reachability/RTT across domestic & global targets.
pub async fn run_split_route_matrix(
    mixed_port: Option<u16>,
    config_snapshot: netprism_core::AppConfig,
) -> Vec<SplitRouteTargetResult> {
    let targets: Vec<(&'static str, &'static str, &'static str, &'static str)> = vec![
        ("Baidu", "www.baidu.com", "/", "国内"),
        ("Bilibili", "www.bilibili.com", "/", "国内"),
        ("QQ", "www.qq.com", "/", "国内"),
        ("Google", "www.google.com", "/generate_204", "海外"),
        ("YouTube", "www.youtube.com", "/generate_204", "海外"),
        ("GitHub", "github.com", "/", "海外"),
        ("OpenAI", "api.openai.com", "/", "AI"),
        ("TikTok", "www.tiktok.com", "/", "海外"),
        ("Cloudflare", "cp.cloudflare.com", "/generate_204", "海外"),
    ];
    let mut handles = Vec::with_capacity(targets.len());
    for (name, host, path, cat) in targets {
        let eval = netprism_core::evaluate_route(&config_snapshot, host);
        let matched_rule = format!("{} ({})", eval.matched_kind, eval.matched_pattern);
        let chain = eval.resolved_chain.join(" → ");
        handles.push(tokio::spawn(async move {
            match http_probe_via_mixed(mixed_port, host, path).await {
                Ok((code, rtt)) => SplitRouteTargetResult {
                    name: name.into(),
                    host: host.into(),
                    category: cat,
                    matched_rule,
                    outbound_chain: chain,
                    status_code: Some(code),
                    rtt_ms: Some(rtt),
                    ok: code < 500,
                    detail: format!("HTTP {}", code),
                },
                Err(e) => SplitRouteTargetResult {
                    name: name.into(),
                    host: host.into(),
                    category: cat,
                    matched_rule,
                    outbound_chain: chain,
                    status_code: None,
                    rtt_ms: None,
                    ok: false,
                    detail: e.to_string(),
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}

/// Streams up to 10 MB through the active outbound (via `mitm-egress-in` SOCKS5 auth)
/// to measure real download throughput (Mbps & MB/s) and TTFB.
pub async fn run_proxy_speed_test(
    socks_port: Option<u16>,
    auth_user: String,
    node_tag: String,
) -> SpeedTestResult {
    let sources = [
        ("speed.cloudflare.com", "/__down?bytes=10000000"),
        ("cachefly.cachefly.net", "/10mb.test"),
    ];
    let mut last_err = None;
    for (host, path) in sources {
        let start = std::time::Instant::now();
        let tcp_res = if let Some(sp) = socks_port {
            socks5_connect_with_auth(sp, &auth_user, host, 80, Duration::from_secs(5)).await
        } else {
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, 80)))
                .await
                .map_err(anyhow::Error::from)
                .and_then(|r| r.map_err(anyhow::Error::from))
        };
        let Ok(tcp) = tcp_res else {
            last_err = tcp_res.err().map(|e| e.to_string());
            continue;
        };
        let Ok((mut sender, conn)) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
        else {
            last_err = Some("HTTP handshake failed".into());
            continue;
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let Ok(req) = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", host)
            .header("user-agent", "curl/8.4.0")
            .header("connection", "close")
            .body(Empty::<hyper::body::Bytes>::new())
        else {
            continue;
        };
        let resp = match tokio::time::timeout(Duration::from_secs(6), sender.send_request(req)).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                last_err = Some(e.to_string());
                continue;
            }
            Err(_) => {
                last_err = Some(crate::i18n::t("测速响应超时").into());
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = Some(format!("HTTP {}", resp.status()));
            continue;
        }
        let ttfb_ms = start.elapsed().as_millis().max(1) as u32;
        let dl_start = std::time::Instant::now();
        let deadline = dl_start + Duration::from_secs(10);
        let mut body = resp.into_body();
        let mut total_bytes = 0u64;
        while let Ok(Some(frame_res)) =
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), body.frame()).await
        {
            match frame_res {
                Ok(frame) => {
                    if let Some(chunk) = frame.data_ref() {
                        total_bytes += chunk.len() as u64;
                        if total_bytes >= 10_000_000 {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let elapsed_secs = dl_start.elapsed().as_secs_f64().max(0.05);
        let elapsed_ms = start.elapsed().as_millis().max(1) as u32;
        if total_bytes > 0 {
            let mb_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs;
            let mbps = (total_bytes as f64 * 8.0 / 1_000_000.0) / elapsed_secs;
            return SpeedTestResult {
                throughput_mbps: mbps,
                throughput_mb_s: mb_s,
                bytes_downloaded: total_bytes,
                ttfb_ms,
                elapsed_ms,
                node_tag,
                tested_at: chrono::Local::now().format("%H:%M:%S").to_string(),
                error: None,
            };
        }
        last_err = Some(crate::i18n::t("未收到测速数据").into());
    }
    SpeedTestResult {
        throughput_mbps: 0.0,
        throughput_mb_s: 0.0,
        bytes_downloaded: 0,
        ttfb_ms: 0,
        elapsed_ms: 0,
        node_tag,
        tested_at: chrono::Local::now().format("%H:%M:%S").to_string(),
        error: Some(last_err.unwrap_or_else(|| crate::i18n::t("测速失败").into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_route_archetypes_correctly() {
        let cn_entry = EntryNodeDetail {
            resolved_ip: "58.247.1.1".into(),
            country_code: "CN".into(),
            ..Default::default()
        };
        let hk_exit = EndpointExitDetail {
            ip: "103.21.1.2".into(),
            country_code: "HK".into(),
            ..Default::default()
        };
        assert_eq!(
            classify_route_archetype(Some(&cn_entry), &hk_exit),
            "专线 / 中转 (IEPL/BGP)"
        );

        let same_entry = EntryNodeDetail {
            resolved_ip: "103.21.1.2".into(),
            country_code: "HK".into(),
            ..Default::default()
        };
        assert_eq!(
            classify_route_archetype(Some(&same_entry), &hk_exit),
            "直连落地 (Direct)"
        );

        let jp_entry = EntryNodeDetail {
            resolved_ip: "45.10.2.3".into(),
            country_code: "JP".into(),
            ..Default::default()
        };
        assert_eq!(
            classify_route_archetype(Some(&jp_entry), &hk_exit),
            "多跳中转 (Multi-Hop)"
        );
    }

    #[test]
    fn parses_unified_delay_urls() {
        assert_eq!(
            parse_unified_delay_target("http://www.gstatic.com/generate_204"),
            (false, "www.gstatic.com".into(), 80, "/generate_204".into())
        );
        assert_eq!(
            parse_unified_delay_target("http://cp.cloudflare.com:8080/test"),
            (false, "cp.cloudflare.com".into(), 8080, "/test".into())
        );
        assert_eq!(
            parse_unified_delay_target("https://www.gstatic.com/generate_204"),
            (true, "www.gstatic.com".into(), 443, "/generate_204".into())
        );
        assert_eq!(
            parse_unified_delay_target(""),
            (false, "www.gstatic.com".into(), 80, "/generate_204".into())
        );
    }

    #[test]
    fn strictly_validates_probe_http_status_codes() {
        assert!(is_valid_probe_status("/generate_204", 204));
        assert!(!is_valid_probe_status("/generate_204", 200));
        assert!(!is_valid_probe_status("/generate_204", 400));
        assert!(!is_valid_probe_status("/generate_204", 403));
        assert!(!is_valid_probe_status("/generate_204", 404));
        assert!(!is_valid_probe_status("/generate_204", 500));
        assert!(!is_valid_probe_status("/generate_204", 502));
        assert!(!is_valid_probe_status("/generate_204", 504));
        assert!(is_valid_probe_status("/health", 200));
        assert!(is_valid_probe_status("/health", 302));
        assert!(!is_valid_probe_status("/health", 403));
        assert!(!is_valid_probe_status("/health", 502));
    }
}
