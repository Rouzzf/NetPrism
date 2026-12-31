#![allow(deprecated)]

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_REDIRECTS: usize = 8;
const USER_AGENTS: [&str; 3] = [
    "clash-verge/v2.2.3",
    "Surge/5.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
];

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector(insecure: bool) -> Arc<TlsConnector> {
    if !insecure {
        return crate::ca::client_tls_connector();
    }
    crate::ca::ensure_crypto_provider();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(TlsConnector::from(Arc::new(cfg)))
}

/// Rich subscription download payload matching Clash Verge Rev metadata extraction.
#[derive(Debug, Clone, Default)]
pub struct FetchedSubscription {
    pub body: String,
    pub filename: Option<String>,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<u64>,
    pub update_interval_hours: Option<u64>,
    pub home_url: Option<String>,
    pub provider_payloads: Vec<String>,
}

/// Repairs malformed provider URLs that append parameters with `&` instead of `?` (Clash Verge parity).
pub fn repair_subscription_url(raw: &str) -> Result<Url> {
    let mut url = Url::parse(raw.trim()).context("无效的订阅 URL")?;
    if url.query().is_none() {
        if let Some(index) = url.path().find('&') {
            let path = url.path().to_owned();
            url.set_path(&path[..index]);
            url.query_pairs_mut()
                .extend_pairs(url::form_urlencoded::parse(&path.as_bytes()[index + 1..]));
        }
    }
    Ok(url)
}

/// Convenience helper returning just the fetched body string.
pub async fn fetch_subscription_url(raw_url: &str, proxy_candidates: &[String]) -> Result<String> {
    Ok(fetch_subscription_full(raw_url, proxy_candidates, false)
        .await?
        .body)
}

/// Fetches a subscription or remote `.sgmodule` URL resiliently:
/// - Repairs URLs with `&` in path before `?`
/// - Follows up to 8 HTTP redirects (absolute & relative)
/// - Supports HTTP/1.1 and HTTP/2 over TLS
/// - Decompresses `gzip`, `deflate`, and `br` (Brotli)
/// - Retries strict TLS with insecure verifier on self-signed / incomplete cert chains
/// - Retries UA-gated endpoints across `clash-verge`, `Surge`, and browser User-Agents
/// - Falls back from direct connection through each candidate proxy (`http://` or `socks5://`)
/// - Extracts `subscription-userinfo`, `content-disposition`, `profile-update-interval`, `profile-web-page-url`
pub async fn fetch_subscription_full(
    raw_url: &str,
    proxy_candidates: &[String],
    proxy_only: bool,
) -> Result<FetchedSubscription> {
    let initial = repair_subscription_url(raw_url)?;
    if !matches!(initial.scheme(), "http" | "https") {
        bail!("不支持的协议: {}", initial.scheme());
    }

    let mut fetched = fetch_subscription_full_single(&initial, proxy_candidates, proxy_only).await?;
    let provider_urls = netprism_core::extract_clash_proxy_provider_urls(&fetched.body);
    if !provider_urls.is_empty() {
        for p_url in provider_urls.into_iter().take(4) {
            if let Ok(parsed_p) = repair_subscription_url(&p_url) {
                if matches!(parsed_p.scheme(), "http" | "https") {
                    if let Ok(p_sub) =
                        fetch_subscription_full_single(&parsed_p, proxy_candidates, proxy_only)
                            .await
                    {
                        if !p_sub.body.trim().is_empty() {
                            fetched.provider_payloads.push(p_sub.body);
                        }
                    }
                }
            }
        }
    }
    Ok(fetched)
}

/// Fetches raw binary bytes (used for GitHub `sing-box` `.srs` rule-sets) with proxy fallback.
pub async fn fetch_binary_url(raw_url: &str, proxy_candidates: &[String]) -> Result<Vec<u8>> {
    let url = Url::parse(raw_url.trim()).context("无效的规则集 URL")?;
    let _ = url.host_str().context("URL 缺少主机名")?;

    let mut routes: Vec<Option<String>> = vec![None];
    for p in proxy_candidates {
        let pt = p.trim();
        if !pt.is_empty() && !routes.iter().any(|r| r.as_deref() == Some(pt)) {
            routes.push(Some(pt.to_string()));
        }
    }

    let mut last_err = String::from("无可用路由");
    for proxy in routes {
        let attempt = async {
            let mut cur_url = url.clone();
            let mut redirects = 0usize;
            loop {
                let c_host = cur_url
                    .host_str()
                    .context("无效 URL 主机")?
                    .to_string();
                let c_port = cur_url.port_or_known_default().unwrap_or(443);
                if redirects > 0 && is_ssrf_blocked_host(&c_host) {
                    bail!("拒绝重定向到内网/回环地址: {}", c_host);
                }
                let host_hdr = if (cur_url.scheme() == "https" && c_port == 443)
                    || (cur_url.scheme() == "http" && c_port == 80)
                {
                    format_host_for_header(&c_host)
                } else {
                    format!("{}:{}", format_host_for_header(&c_host), c_port)
                };
                let pq = match cur_url.query() {
                    Some(q) => format!("{}?{}", cur_url.path(), q),
                    None => cur_url.path().to_string(),
                };
                let req_uri = if proxy
                    .as_deref()
                    .map(|p| p.starts_with("http://") || p.starts_with("https://"))
                    .unwrap_or(false)
                    && cur_url.scheme() == "http"
                {
                    cur_url.as_str().to_string()
                } else {
                    pq
                };
                let (status, hdrs, raw) = if cur_url.scheme() == "https" {
                    send_https_attempt(
                        &c_host,
                        c_port,
                        proxy.as_deref(),
                        &req_uri,
                        &host_hdr,
                        "NetPrism/2.0",
                        false,
                    )
                    .await?
                } else {
                    let tcp = match proxy.as_deref() {
                        Some(p) if p.starts_with("http://") || p.starts_with("https://") => {
                            let p_url = Url::parse(p)?;
                            let ph = p_url.host_str().context("无效代理主机")?;
                            connect_timeout(ph, p_url.port().unwrap_or(80)).await?
                        }
                        Some(p) => connect_via_socks5(p, &c_host, c_port).await?,
                        None => connect_timeout(&c_host, c_port).await?,
                    };
                    let req = build_get_request(&req_uri, &host_hdr, "NetPrism/2.0")?;
                    do_http1(tcp, req).await?
                };
                if status.is_redirection() && redirects < 5 {
                    if let Some(loc) = hdrs.get(header::LOCATION).and_then(|v| v.to_str().ok()) {
                        let next = cur_url.join(loc.trim()).context("无效重定向 URL")?;
                        cur_url = next;
                        redirects += 1;
                        continue;
                    }
                }
                if !status.is_success() {
                    bail!("HTTP {}", status);
                }
                let encoding = hdrs
                    .get(header::CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let decoded = decompress_body(&raw, &encoding);
                if decoded.len() < 4 || &decoded[..3] != b"SRS" || !(1..=3).contains(&decoded[3]) {
                    bail!("规则集文件魔数校验失败（非有效 .srs 二进制）");
                }
                return Ok::<Vec<u8>, anyhow::Error>(decoded);
            }
        };
        match tokio::time::timeout(Duration::from_secs(18), attempt).await {
            Ok(Ok(bytes)) => return Ok(bytes),
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "请求超时".into(),
        }
    }
    bail!("下载失败: {}", last_err)
}

fn is_ssrf_blocked_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                let s0 = v6.segments()[0];
                v6.is_loopback() || v6.is_unspecified() || (s0 & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

/// Syncs official SagerNet `sing-box` binary `.srs` rule-sets from GitHub (with jsDelivr mirror fallback)
/// into `dest_dir` atomically. Returns `(synced_count, failed_tags)`.
pub async fn sync_github_rulesets(
    items: &[(String, bool)], // (name, is_geoip)
    dest_dir: &std::path::Path,
    proxy_candidates: &[String],
) -> (usize, Vec<String>) {
    let _ = std::fs::create_dir_all(dest_dir);
    let mut ok = 0usize;
    let mut failed = Vec::new();
    for (name, is_geoip) in items {
        let norm = name.trim().to_ascii_lowercase();
        if norm.is_empty() || norm == "private" || norm == "lan" {
            continue;
        }
        let (repo, prefix) = if *is_geoip {
            ("sing-geoip", "geoip")
        } else {
            ("sing-geosite", "geosite")
        };
        let tag = format!("{}-{}", prefix, norm);
        let urls = [
            format!(
                "https://raw.githubusercontent.com/SagerNet/{}/rule-set/{}.srs",
                repo, tag
            ),
            format!(
                "https://cdn.jsdelivr.net/gh/SagerNet/{}@rule-set/{}.srs",
                repo, tag
            ),
        ];
        let mut downloaded = None;
        for u in &urls {
            if let Ok(bytes) = fetch_binary_url(u, proxy_candidates).await {
                downloaded = Some(bytes);
                break;
            }
        }
        if let Some(bytes) = downloaded {
            let final_path = dest_dir.join(format!("{}.srs", tag));
            let tmp_path = dest_dir.join(format!("{}.srs.tmp", tag));
            if tokio::fs::write(&tmp_path, &bytes).await.is_ok()
                && tokio::fs::rename(&tmp_path, &final_path).await.is_ok()
            {
                ok += 1;
            } else {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                failed.push(tag);
            }
        } else {
            failed.push(tag);
        }
    }
    (ok, failed)
}

async fn fetch_subscription_full_single(
    initial: &Url,
    proxy_candidates: &[String],
    proxy_only: bool,
) -> Result<FetchedSubscription> {
    let mut routes: Vec<Option<String>> = Vec::new();
    if !proxy_only || proxy_candidates.is_empty() {
        routes.push(None);
    }
    for p in proxy_candidates {
        let pt = p.trim();
        if !pt.is_empty() && !routes.iter().any(|r| r.as_deref() == Some(pt)) {
            routes.push(Some(pt.to_string()));
        }
    }

    let mut errors = Vec::new();
    for proxy in &routes {
        let route_label = proxy.as_deref().unwrap_or("直连");
        let mut last_ua_sub: Option<FetchedSubscription> = None;
        for (ua_idx, ua) in USER_AGENTS.iter().enumerate() {
            match tokio::time::timeout(
                Duration::from_secs(20),
                fetch_with_redirects(&initial, ua, proxy.as_deref()),
            )
            .await
            {
                Ok(Ok((status, sub))) => {
                    let trimmed = sub.body.trim_start().to_ascii_lowercase();
                    let looks_html =
                        trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html");
                    if (status == StatusCode::FORBIDDEN
                        || status == StatusCode::BAD_REQUEST
                        || looks_html)
                        && ua_idx + 1 < USER_AGENTS.len()
                    {
                        if status.is_success() && !looks_html {
                            last_ua_sub = Some(sub);
                        }
                        continue;
                    }
                    if !status.is_success() {
                        errors.push(format!("{}: HTTP {}", route_label, status));
                        break;
                    }
                    if looks_html {
                        errors.push(format!("{}: 返回了 HTML 页面而非订阅内容", route_label));
                        break;
                    }
                    return Ok(sub);
                }
                Ok(Err(e)) => {
                    errors.push(format!("{}: {}", route_label, e));
                    break;
                }
                Err(_) => {
                    errors.push(format!("{}: 请求超时 (20s)", route_label));
                    break;
                }
            }
        }
        if let Some(sub) = last_ua_sub {
            if !sub.body.trim().is_empty()
                && !sub.body.trim_start().to_ascii_lowercase().starts_with("<html")
            {
                return Ok(sub);
            }
        }
    }

    bail!("拉取失败（{}）", errors.join(" | "))
}

async fn fetch_with_redirects(
    start_url: &Url,
    user_agent: &str,
    proxy: Option<&str>,
) -> Result<(StatusCode, FetchedSubscription)> {
    let mut current = start_url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let (status, headers, body) = send_single_get(&current, user_agent, proxy).await?;
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if let Some(loc) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) {
                current = current
                    .join(loc.trim())
                    .with_context(|| format!("无效的重定向地址: {}", loc))?;
                continue;
            }
        }
        let sub = extract_subscription_metadata(&current, &headers, body);
        return Ok((status, sub));
    }
    bail!("重定向次数过多 (>{})", MAX_REDIRECTS)
}

fn extract_subscription_metadata(
    url: &Url,
    headers: &http::HeaderMap,
    body: String,
) -> FetchedSubscription {
    let mut upload_bytes = None;
    let mut download_bytes = None;
    let mut total_bytes = None;
    let mut expire_unix = None;

    for (name, value) in headers.iter() {
        let key_lower = name.as_str().to_ascii_lowercase();
        let Some(prefix) = key_lower.strip_suffix("subscription-userinfo") else {
            continue;
        };
        if !prefix.is_empty() && !prefix.ends_with('-') {
            continue;
        }
        let raw = value.to_str().unwrap_or("");
        for seg in raw.split(';').map(str::trim) {
            let Some((k, v)) = seg.split_once('=') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => upload_bytes = parse_usage_u64(v.trim()),
                "download" => download_bytes = parse_usage_u64(v.trim()),
                "total" => total_bytes = parse_usage_u64(v.trim()),
                "expire" => expire_unix = parse_usage_u64(v.trim()),
                _ => {}
            }
        }
        break;
    }

    let update_interval_hours = headers
        .get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let home_url = headers
        .get("profile-web-page-url")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"));

    let filename = headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_disposition_filename)
        .or_else(|| {
            let seg = url.path().rsplit('/').next()?;
            let dec = url::form_urlencoded::parse(format!("v={}", seg).as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| seg.to_string());
            let clean = dec.trim().to_string();
            (!clean.is_empty()).then_some(clean)
        });

    FetchedSubscription {
        body,
        filename,
        upload_bytes,
        download_bytes,
        total_bytes,
        expire_unix,
        update_interval_hours,
        home_url,
        provider_payloads: Vec::new(),
    }
}

fn parse_usage_u64(raw: &str) -> Option<u64> {
    raw.parse::<u64>().ok().or_else(|| {
        raw.parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && *v < u64::MAX as f64)
            .map(|v| v as u64)
    })
}

fn parse_content_disposition_filename(header_val: &str) -> Option<String> {
    let mut plain = None;
    for part in header_val.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "filename*" {
            let encoded = val.splitn(3, '\'').nth(2).unwrap_or(val);
            let dec = url::form_urlencoded::parse(format!("v={}", encoded).as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| encoded.to_string());
            let clean = dec.trim().to_string();
            if !clean.is_empty() {
                return Some(clean);
            }
        } else if key == "filename" && plain.is_none() {
            let unquoted = val.trim_matches('"').trim();
            if !unquoted.is_empty() {
                plain = Some(unquoted.to_string());
            }
        }
    }
    plain
}

async fn send_single_get(
    url: &Url,
    user_agent: &str,
    proxy: Option<&str>,
) -> Result<(StatusCode, http::HeaderMap, String)> {
    let scheme = url.scheme();
    let host = url.host_str().context("URL 缺少主机名")?.to_string();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = url.port().unwrap_or(default_port);
    let host_header = if port == default_port {
        format_host_for_header(&host)
    } else {
        format!("{}:{}", format_host_for_header(&host), port)
    };
    let path_q = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let path_q = if path_q.is_empty() { "/".into() } else { path_q };

    let use_http_proxy_abs_uri = proxy
        .map(|p| p.starts_with("http://") || p.starts_with("https://"))
        .unwrap_or(false)
        && scheme == "http";

    let req_uri = if use_http_proxy_abs_uri {
        url.as_str().to_string()
    } else {
        path_q
    };

    let (status, headers, raw_body) = match (scheme, proxy) {
        ("http", Some(proxy_url)) if proxy_url.starts_with("http://") || proxy_url.starts_with("https://") => {
            let p_url = Url::parse(proxy_url).context("无效的代理 URL")?;
            let p_host = p_url.host_str().context("代理 URL 缺少主机名")?;
            let p_port = p_url.port().unwrap_or(80);
            let tcp = connect_timeout(p_host, p_port).await?;
            let req = build_get_request(&req_uri, &host_header, user_agent)?;
            do_http1(tcp, req).await?
        }
        ("http", Some(proxy_url)) => {
            let stream = connect_via_socks5(proxy_url, &host, port).await?;
            let req = build_get_request(&req_uri, &host_header, user_agent)?;
            do_http1(stream, req).await?
        }
        ("http", None) => {
            let tcp = connect_timeout(&host, port).await?;
            let req = build_get_request(&req_uri, &host_header, user_agent)?;
            do_http1(tcp, req).await?
        }
        ("https", _) => {
            // Try strict OS root certs first; fall back to insecure verifier on cert failure.
            match send_https_attempt(&host, port, proxy, &req_uri, &host_header, user_agent, false).await {
                Ok(res) => res,
                Err(strict_err) => {
                    let msg = format!("{:#}", strict_err).to_ascii_lowercase();
                    let is_cert_err = msg.contains("certificate")
                        || msg.contains("cert")
                        || msg.contains("unknownissuer")
                        || msg.contains("invalidpeername")
                        || msg.contains("expired")
                        || msg.contains("tls");
                    if is_cert_err {
                        send_https_attempt(&host, port, proxy, &req_uri, &host_header, user_agent, true).await?
                    } else {
                        return Err(strict_err);
                    }
                }
            }
        }
        (other, _) => bail!("不支持的协议: {}", other),
    };

    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let decoded = decompress_body(&raw_body, &encoding);
    let text = String::from_utf8_lossy(&decoded).to_string();
    Ok((status, headers, text))
}

fn build_get_request(uri: &str, host_header: &str, user_agent: &str) -> Result<Request<Full<Bytes>>> {
    Ok(Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::HOST, host_header)
        .header(header::USER_AGENT, user_agent)
        .header(header::ACCEPT, "*/*")
        .header(header::ACCEPT_ENCODING, "gzip, deflate, br")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?)
}

async fn send_https_attempt(
    host: &str,
    port: u16,
    proxy: Option<&str>,
    req_uri: &str,
    host_header: &str,
    user_agent: &str,
    insecure: bool,
) -> Result<(StatusCode, http::HeaderMap, Bytes)> {
    let tcp = match proxy {
        Some(p) if p.starts_with("http://") || p.starts_with("https://") => {
            connect_via_http_connect(p, host, port).await?
        }
        Some(p) => connect_via_socks5(p, host, port).await?,
        None => connect_timeout(host, port).await?,
    };
    let sni = ServerName::try_from(host.to_string()).context("无效 TLS SNI 域名")?;
    let connector = build_tls_connector(insecure);
    let tls_stream = tokio::time::timeout(Duration::from_secs(12), connector.connect(sni, tcp))
        .await
        .context("TLS 握手超时")?
        .context("TLS 握手失败")?;
    let req = build_get_request(req_uri, host_header, user_agent)?;
    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    if is_h2 {
        do_http2(tls_stream, req).await
    } else {
        do_http1(tls_stream, req).await
    }
}

async fn do_http1<S>(
    stream: S,
    req: Request<Full<Bytes>>,
) -> Result<(StatusCode, http::HeaderMap, Bytes)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, headers, body))
}

async fn do_http2<S>(
    stream: S,
    mut req: Request<Full<Bytes>>,
) -> Result<(StatusCode, http::HeaderMap, Bytes)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // HTTP/2 uses `:authority` pseudo-header instead of `Host`, and rejects `Connection`.
    let host_val = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    req.headers_mut().remove(header::CONNECTION);
    if let Some(h) = host_val {
        req.headers_mut().remove(header::HOST);
        let pq = req.uri().path_and_query().map(|x| x.as_str()).unwrap_or("/");
        *req.uri_mut() = format!("https://{}{}", h, pq).parse()?;
    }
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, headers, body))
}

async fn connect_timeout(host: &str, port: u16) -> Result<TcpStream> {
    tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect((host, port)),
    )
    .await
    .context("连接服务器超时 (12s)")?
    .with_context(|| format!("连接 {}:{} 失败", host, port))
}

async fn connect_via_http_connect(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let p_url = Url::parse(proxy_url).context("无效的 HTTP 代理 URL")?;
    let p_host = p_url.host_str().context("HTTP 代理缺少主机名")?;
    let p_port = p_url.port().unwrap_or(80);
    let mut tcp = connect_timeout(p_host, p_port).await?;
    let connect_req = format!(
        "CONNECT {0}:{1} HTTP/1.1\r\nHost: {0}:{1}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        format_host_for_header(target_host),
        target_port
    );
    tcp.write_all(connect_req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut tmp))
            .await
            .context("代理 CONNECT 响应超时")??;
        if n == 0 {
            bail!("HTTP 代理提前关闭连接");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
            break;
        }
    }
    let header_line = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    if !header_line.contains(" 200") {
        bail!("HTTP 代理 CONNECT 拒绝: {}", header_line);
    }
    Ok(tcp)
}

async fn connect_via_socks5(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let p_url = Url::parse(proxy_url).context("无效的 SOCKS5 代理 URL")?;
    let p_host = p_url.host_str().context("SOCKS5 代理缺少主机名")?;
    let p_port = p_url.port().unwrap_or(1080);
    let mut tcp = connect_timeout(p_host, p_port).await?;

    // Greeting: VER=5, NMETHODS=1, NO AUTH (0x00)
    tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp[0] != 0x05 || resp[1] != 0x00 {
        bail!("SOCKS5 代理握手失败");
    }

    let mut req = Vec::with_capacity(target_host.len() + 8);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // CONNECT
    if let Ok(v4) = target_host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        if target_host.len() > 255 {
            bail!("域名过长");
        }
        req.push(0x03);
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    tcp.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT 失败 (code={})", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            tcp.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            tcp.read_exact(&mut len_b).await?;
            let mut skip = vec![0u8; len_b[0] as usize + 2];
            tcp.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            tcp.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(tcp)
}

fn format_host_for_header(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

fn decompress_body(raw: &[u8], encoding: &str) -> Vec<u8> {
    if encoding.contains("br") {
        let mut dec = brotli_decompressor::Decompressor::new(raw, 4096);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
    }
    if encoding.contains("gzip") || (raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) {
        let mut dec = flate2::read::GzDecoder::new(raw);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
    }
    if encoding.contains("deflate") {
        let mut dec = flate2::read::ZlibDecoder::new(raw);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
        let mut ddec = flate2::read::DeflateDecoder::new(raw);
        out.clear();
        if ddec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return out;
        }
    }
    raw.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_self_signed_acceptor() -> TlsAcceptor {
        crate::ca::ensure_crypto_provider();
        let rc = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])
            .unwrap();
        let cert_der = rc.cert.der().clone();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(rc.signing_key.serialize_der());
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn live_sub_fetch_redirects_gzip_self_signed_and_parses_clash_yaml() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = make_self_signed_acceptor();

        let yaml = "proxies:\n  - {name: 'GZ-JP', type: trojan, server: jp.example.com, port: 443, password: pw}\n";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(yaml.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();

        tokio::spawn(async move {
            let mut served = 0;
            while served < 2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    // Strict TLS attempt rejected self-signed cert; wait for insecure retry.
                    continue;
                };
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
                if served == 0 {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /real-sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes()).await;
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_bytes.len()
                    );
                    let _ = tls.write_all(hdr.as_bytes()).await;
                    let _ = tls.write_all(&gz_bytes).await;
                }
                served += 1;
            }
        });

        let url = format!("https://127.0.0.1:{}/start", addr.port());
        let text = fetch_subscription_url(&url, &[]).await.unwrap();
        let nodes = netprism_core::parse_subscription(&text).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tag, "GZ-JP");
    }

    #[tokio::test]
    async fn live_sub_fetch_base64_vmess_ss_vless_hy2_with_ua_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let vmess_json = r#"{"v":"2","ps":"HK-VMess","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","path":"/ws","tls":"tls"}"#;
        let ss_user = STANDARD_NO_PAD.encode("aes-256-gcm:pw");
        let raw = format!(
            "vmess://{}\nss://{}@ss.example.com:8388#HK-SS\nhysteria2://pw@hy.example.com:8443?sni=hy.example.com#JP-HY2\n",
            STANDARD_NO_PAD.encode(vmess_json),
            ss_user
        );
        let b64 = STANDARD.encode(raw);

        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.contains("clash-verge") {
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden";
                    tcp.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b64.len(),
                        b64
                    );
                    tcp.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let url = format!("http://127.0.0.1:{}/sub", addr.port());
        let text = fetch_subscription_url(&url, &[]).await.unwrap();
        let nodes = netprism_core::parse_subscription(&text).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].tag, "HK-VMess");
        assert_eq!(nodes[1].tag, "HK-SS");
        assert_eq!(nodes[2].tag, "JP-HY2");
    }

    #[tokio::test]
    async fn live_sub_fetch_via_http_proxy_connect_tunnel() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let acceptor = make_self_signed_acceptor();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = origin_listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
                let body = "trojan://pass@ok.example.com:443#ViaProxy";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                break;
            }
        });

        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = proxy_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let Ok(n) = client.read(&mut buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with("CONNECT "));
                let target = req.split_whitespace().nth(1).unwrap().to_string();
                let mut upstream = TcpStream::connect(&target).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let proxy_url = format!("http://127.0.0.1:{}", proxy_addr.port());
        let target_url = format!("https://127.0.0.1:{}/sub", origin_addr.port());
        let text = fetch_subscription_url(&target_url, &[proxy_url]).await.unwrap();
        let nodes = netprism_core::parse_subscription(&text).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tag, "ViaProxy");
    }

    #[tokio::test]
    async fn live_sub_fetch_parses_userinfo_disposition_and_ampersand_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = tcp.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("GET /sub?flag=clash "),
                "expected repaired query string, got: {}",
                req.lines().next().unwrap_or("")
            );
            let body = "proxies:\n  - {name: 'Meta-Node', type: trojan, server: m.example.com, port: 443, password: pw}\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
Content-Disposition: attachment; filename*=UTF-8''My%20Airport.yaml; filename=fallback.yaml\r\n\
subscription-userinfo: upload=1024.5; download=2048.9; total=1048576; expire=1800801383\r\n\
profile-update-interval: 24\r\n\
profile-web-page-url: https://airport.example.com\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tcp.write_all(resp.as_bytes()).await.unwrap();
        });

        let raw_url = format!("http://127.0.0.1:{}/sub&flag=clash", addr.port());
        let fetched = fetch_subscription_full(&raw_url, &[], false).await.unwrap();
        assert_eq!(fetched.filename.as_deref(), Some("My Airport.yaml"));
        assert_eq!(fetched.upload_bytes, Some(1024));
        assert_eq!(fetched.download_bytes, Some(2048));
        assert_eq!(fetched.total_bytes, Some(1048576));
        assert_eq!(fetched.expire_unix, Some(1800801383));
        assert_eq!(fetched.update_interval_hours, Some(24));
        assert_eq!(fetched.home_url.as_deref(), Some("https://airport.example.com"));
        let nodes = netprism_core::parse_subscription(&fetched.body).unwrap();
        assert_eq!(nodes.len(), 1);
    }
}
