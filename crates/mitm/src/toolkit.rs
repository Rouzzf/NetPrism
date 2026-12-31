#![allow(deprecated)]

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use url::Url;

// =========================================================================
// A. Multi-Source Parallel DNS Lab (dig / dnsrecon equivalent)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResolverResult {
    pub resolver: String,
    pub latency_ms: u64,
    pub rcode: String,
    pub answers: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLabReport {
    pub domain: String,
    pub record_type: String,
    pub results: Vec<DnsResolverResult>,
    pub mismatch_warning: Option<String>,
}

pub fn dns_qtype_from_str(rt: &str) -> u16 {
    match rt.trim().to_ascii_uppercase().as_str() {
        "AAAA" => 28,
        "CNAME" => 5,
        "MX" => 15,
        "TXT" => 16,
        "NS" => 2,
        "SOA" => 6,
        "PTR" => 12,
        "SRV" => 33,
        "CAA" => 257,
        _ => 1, // A
    }
}

pub fn build_dns_query_packet(domain: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Recursion Desired
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in domain.trim().trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let b = label.as_bytes();
        let len = b.len().min(63);
        pkt.push(len as u8);
        pkt.extend_from_slice(&b[..len]);
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN class
    pkt
}

pub fn parse_dns_response_packet(buf: &[u8]) -> (String, Vec<String>) {
    if buf.len() < 12 {
        return ("MALFORMED".into(), Vec::new());
    }
    let rcode_num = buf[3] & 0x0f;
    let rcode = match rcode_num {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        5 => "REFUSED",
        _ => "ERR",
    }
    .to_string();

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount {
        if let Some((_, next)) = read_dns_name(buf, pos) {
            pos = next + 4;
        } else {
            return (rcode, Vec::new());
        }
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let Some((_name, after_name)) = read_dns_name(buf, pos) else {
            break;
        };
        if after_name + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            buf[after_name + 4],
            buf[after_name + 5],
            buf[after_name + 6],
            buf[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > buf.len() {
            break;
        }
        let rdata = &buf[rdata_start..rdata_end];

        let val = match rtype {
            1 if rdlen == 4 => format!(
                "A {}.{}.{}.{} (TTL {})",
                rdata[0], rdata[1], rdata[2], rdata[3], ttl
            ),
            28 if rdlen == 16 => {
                let oct: [u8; 16] = rdata.try_into().unwrap();
                format!("AAAA {} (TTL {})", std::net::Ipv6Addr::from(oct), ttl)
            }
            5 => read_dns_name(buf, rdata_start)
                .map(|(n, _)| format!("CNAME {} (TTL {})", n, ttl))
                .unwrap_or_else(|| format!("CNAME <raw> (TTL {})", ttl)),
            2 => read_dns_name(buf, rdata_start)
                .map(|(n, _)| format!("NS {} (TTL {})", n, ttl))
                .unwrap_or_else(|| format!("NS <raw> (TTL {})", ttl)),
            12 => read_dns_name(buf, rdata_start)
                .map(|(n, _)| format!("PTR {} (TTL {})", n, ttl))
                .unwrap_or_else(|| format!("PTR <raw> (TTL {})", ttl)),
            15 if rdlen >= 3 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                read_dns_name(buf, rdata_start + 2)
                    .map(|(n, _)| format!("MX {} {} (TTL {})", pref, n, ttl))
                    .unwrap_or_else(|| format!("MX {} <raw> (TTL {})", pref, ttl))
            }
            16 if rdlen >= 1 => {
                let mut tpos = 0;
                let mut parts = Vec::new();
                while tpos < rdata.len() {
                    let slen = rdata[tpos] as usize;
                    tpos += 1;
                    if tpos + slen > rdata.len() {
                        break;
                    }
                    parts.push(String::from_utf8_lossy(&rdata[tpos..tpos + slen]).to_string());
                    tpos += slen;
                }
                format!("TXT \"{}\" (TTL {})", parts.join(""), ttl)
            }
            6 => {
                let mname = read_dns_name(buf, rdata_start)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                format!("SOA {} (TTL {})", mname, ttl)
            }
            _ => format!("TYPE{} ({} B, TTL {})", rtype, rdlen, ttl),
        };
        answers.push(val);
        pos = rdata_end;
    }

    (rcode, answers)
}

fn read_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut hops = 0;
    while pos < buf.len() && hops < 32 {
        hops += 1;
        let len = buf[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos..pos + llen]).to_string());
        pos += llen;
    }
    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

async fn query_udp_dns(server_label: &str, server_addr: &str, domain: &str, qtype: u16) -> DnsResolverResult {
    let started = Instant::now();
    let pkt = build_dns_query_packet(domain, qtype, (started.elapsed().subsec_nanos() & 0xffff) as u16 ^ 0x4e50);
    let addr = if server_addr.contains(':') {
        server_addr.to_string()
    } else {
        format!("{}:53", server_addr)
    };
    let bind_addr = "0.0.0.0:0";
    let res = tokio::time::timeout(Duration::from_millis(2500), async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.send_to(&pkt, &addr).await?;
        let mut buf = [0u8; 4096];
        let (n, _) = sock.recv_from(&mut buf).await?;
        Ok::<Vec<u8>, std::io::Error>(buf[..n].to_vec())
    })
    .await;

    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(bytes)) => {
            let (rcode, answers) = parse_dns_response_packet(&bytes);
            DnsResolverResult {
                resolver: server_label.to_string(),
                latency_ms,
                rcode,
                answers,
                error: None,
            }
        }
        Ok(Err(e)) => DnsResolverResult {
            resolver: server_label.to_string(),
            latency_ms,
            rcode: "ERROR".into(),
            answers: Vec::new(),
            error: Some(e.to_string()),
        },
        Err(_) => DnsResolverResult {
            resolver: server_label.to_string(),
            latency_ms,
            rcode: "TIMEOUT".into(),
            answers: Vec::new(),
            error: Some("超时 (2.5s)".into()),
        },
    }
}

async fn query_system_dns(domain: &str) -> DnsResolverResult {
    let started = Instant::now();
    let target = format!("{}:80", domain.trim());
    let res = tokio::time::timeout(Duration::from_millis(2500), tokio::net::lookup_host(target)).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(addrs)) => {
            let mut answers: Vec<String> = addrs
                .map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => format!("A {}", v4),
                    std::net::IpAddr::V6(v6) => format!("AAAA {}", v6),
                })
                .collect();
            answers.sort();
            answers.dedup();
            DnsResolverResult {
                resolver: "系统解析器 (OS)".into(),
                latency_ms,
                rcode: "NOERROR".into(),
                answers,
                error: None,
            }
        }
        Ok(Err(e)) => DnsResolverResult {
            resolver: "系统解析器 (OS)".into(),
            latency_ms,
            rcode: "ERROR".into(),
            answers: Vec::new(),
            error: Some(e.to_string()),
        },
        Err(_) => DnsResolverResult {
            resolver: "系统解析器 (OS)".into(),
            latency_ms,
            rcode: "TIMEOUT".into(),
            answers: Vec::new(),
            error: Some("超时".into()),
        },
    }
}

pub async fn run_dns_lab(domain: &str, record_type: &str, local_dns: &str) -> DnsLabReport {
    let clean_dom = domain.trim().to_string();
    let rt = record_type.trim().to_ascii_uppercase();
    let qtype = dns_qtype_from_str(&rt);
    let local_clean = local_dns
        .trim()
        .strip_prefix("udp://")
        .unwrap_or(local_dns.trim())
        .to_string();
    let local_ip = if local_clean.parse::<std::net::IpAddr>().is_ok() || local_clean.contains(':') {
        local_clean
    } else {
        "223.5.5.5".to_string()
    };

    let local_label = format!("本地 DNS ({})", local_ip);
    let (r_sys, r_local, r_cf, r_google) = tokio::join!(
        query_system_dns(&clean_dom),
        query_udp_dns(&local_label, &local_ip, &clean_dom, qtype),
        query_udp_dns("Cloudflare (1.1.1.1)", "1.1.1.1", &clean_dom, qtype),
        query_udp_dns("Google (8.8.8.8)", "8.8.8.8", &clean_dom, qtype),
    );

    let extract_ips = |res: &DnsResolverResult| -> Vec<String> {
        res.answers
            .iter()
            .filter_map(|a| {
                let parts: Vec<&str> = a.split_whitespace().collect();
                if parts.len() >= 2 && (parts[0] == "A" || parts[0] == "AAAA") {
                    Some(parts[1].to_string())
                } else {
                    None
                }
            })
            .collect()
    };

    let sys_ips = extract_ips(&r_sys);
    let local_ips = extract_ips(&r_local);
    let cf_ips = extract_ips(&r_cf);
    let has_fakeip = sys_ips.iter().any(|ip| ip.starts_with("198.18.") || ip.starts_with("198.19."));

    let mismatch_warning = if has_fakeip {
        Some("系统解析器返回了 Fake-IP (198.18.x.x)，说明当前流量正被 TUN 虚拟网卡接管".into())
    } else if !local_ips.is_empty()
        && !cf_ips.is_empty()
        && !local_ips.iter().any(|ip| cf_ips.contains(ip))
    {
        Some("本地 DNS 与 Cloudflare (1.1.1.1) 返回的 IP 完全不同，可能存在 CDN 分流或 DNS 污染".into())
    } else {
        None
    };

    DnsLabReport {
        domain: clean_dom,
        record_type: rt,
        results: vec![r_sys, r_local, r_cf, r_google],
        mismatch_warning,
    }
}

// =========================================================================
// B. TLS / SSL Deep Certificate & Handshake Inspector (testssl equivalent)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInspectResult {
    pub host: String,
    pub port: u16,
    pub handshake_ms: u64,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub alpn: String,
    pub chain_len: usize,
    pub subject_cn: String,
    pub issuer: String,
    pub san_dns: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub is_trusted: bool,
    pub warning: Option<String>,
}

#[derive(Debug)]
struct CapturingCertVerifier {
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut g) = self.captured.lock() {
            g.clear();
            g.push(end_entity.as_ref().to_vec());
            for inter in intermediates {
                g.push(inter.as_ref().to_vec());
            }
        }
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

pub async fn inspect_tls_endpoint(host: &str, port: u16) -> Result<TlsInspectResult> {
    crate::ca::ensure_crypto_provider();
    let clean_host = host.trim().to_string();
    if clean_host.is_empty() {
        bail!("请输入目标域名");
    }

    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let verifier = Arc::new(CapturingCertVerifier {
        captured: Arc::clone(&captured),
    });

    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));

    let started = Instant::now();
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((clean_host.as_str(), port)),
    )
    .await
    .context("TCP 连接超时")??;

    let sni = ServerName::try_from(clean_host.clone()).context("无效的 TLS 主机名")?;
    let tls_stream = tokio::time::timeout(Duration::from_secs(5), connector.connect(sni, tcp))
        .await
        .context("TLS 握手超时")??;
    let handshake_ms = started.elapsed().as_millis() as u64;

    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map(|v| format!("{:?}", v))
        .unwrap_or_else(|| "Unknown".into());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "Unknown".into());
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string())
        .unwrap_or_else(|| "(无 ALPN)".into());

    let certs = captured.lock().map(|g| g.clone()).unwrap_or_default();
    let chain_len = certs.len();
    let (subject_cn, issuer, san_dns, not_before, not_after) = if let Some(leaf) = certs.first() {
        parse_x509_summary(leaf)
    } else {
        (
            "-".into(),
            "-".into(),
            Vec::new(),
            "-".into(),
            "-".into(),
        )
    };

    // Quick trust verification against system roots.
    let is_trusted = check_system_tls_trust(&clean_host, port).await;
    let warning = if !is_trusted {
        Some("系统根证书库未信任此证书（可能是自签名、已过期或域名不匹配）".into())
    } else if protocol_version.contains("TLSv1_0") || protocol_version.contains("TLSv1_1") {
        Some("检测到过时的 TLS 版本，建议升级至 TLS 1.2 / 1.3".into())
    } else {
        None
    };

    Ok(TlsInspectResult {
        host: clean_host,
        port,
        handshake_ms,
        protocol_version,
        cipher_suite,
        alpn,
        chain_len,
        subject_cn,
        issuer,
        san_dns,
        not_before,
        not_after,
        is_trusted,
        warning,
    })
}

async fn check_system_tls_trust(host: &str, port: u16) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let Ok(sni) = ServerName::try_from(host.to_string()) else {
        return false;
    };
    let Ok(Ok(tcp)) = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect((host, port)),
    )
    .await
    else {
        return false;
    };
    tokio::time::timeout(Duration::from_secs(3), connector.connect(sni, tcp))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

/// Lightweight pure-Rust X.509 DER scanner extracting CN, Issuer, SAN DNS names, and validity times.
pub fn parse_x509_summary(der: &[u8]) -> (String, String, Vec<String>, String, String) {
    let mut subject_cn = String::new();
    let mut issuer_parts = Vec::new();
    let mut san_dns = Vec::new();
    let mut times = Vec::new();

    // Extract UTC/GeneralizedTime strings (tag 0x17 / 0x18).
    let mut i = 0;
    while i + 2 < der.len() {
        let tag = der[i];
        if tag == 0x17 || tag == 0x18 {
            if let Some((len, hdr)) = read_der_len(&der[i + 1..]) {
                let start = i + 1 + hdr;
                let end = start + len;
                if end <= der.len() && (len == 13 || len == 15) {
                    if let Ok(s) = std::str::from_utf8(&der[start..end]) {
                        if s.ends_with('Z') && s.bytes().take(s.len() - 1).all(|b| b.is_ascii_digit()) {
                            times.push(format_x509_time(s));
                        }
                    }
                }
            }
        }
        // OID 2.5.4.3 (CN) = 55 04 03
        if i + 6 < der.len() && der[i] == 0x55 && der[i + 1] == 0x04 && der[i + 2] == 0x03 {
            let vtag = der[i + 3];
            if matches!(vtag, 0x0c | 0x13 | 0x16) {
                if let Some((len, hdr)) = read_der_len(&der[i + 4..]) {
                    let s = i + 4 + hdr;
                    if s + len <= der.len() {
                        if let Ok(val) = std::str::from_utf8(&der[s..s + len]) {
                            if issuer_parts.is_empty() && subject_cn.is_empty() {
                                issuer_parts.push(val.to_string());
                            } else {
                                subject_cn = val.to_string();
                            }
                        }
                    }
                }
            }
        }
        // SAN extension OID 2.5.29.17 = 55 1d 11
        if i + 6 < der.len() && der[i] == 0x55 && der[i + 1] == 0x1d && der[i + 2] == 0x11 {
            let scan_end = (i + 512).min(der.len());
            let mut j = i + 3;
            while j + 2 < scan_end {
                if der[j] == 0x82 {
                    if let Some((len, hdr)) = read_der_len(&der[j + 1..]) {
                        let s = j + 1 + hdr;
                        if len > 0 && len < 128 && s + len <= scan_end {
                            if let Ok(dom) = std::str::from_utf8(&der[s..s + len]) {
                                if dom
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*')
                                    && dom.contains('.')
                                {
                                    if !san_dns.contains(&dom.to_string()) && san_dns.len() < 12 {
                                        san_dns.push(dom.to_string());
                                    }
                                    j = s + len;
                                    continue;
                                }
                            }
                        }
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }

    let issuer = issuer_parts.first().cloned().unwrap_or_else(|| "-".into());
    if subject_cn.is_empty() {
        subject_cn = san_dns.first().cloned().unwrap_or_else(|| issuer.clone());
    }
    let not_before = times.first().cloned().unwrap_or_else(|| "-".into());
    let not_after = times.get(1).cloned().unwrap_or_else(|| "-".into());

    (subject_cn, issuer, san_dns, not_before, not_after)
}

fn read_der_len(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    if first & 0x80 == 0 {
        Some((first as usize, 1))
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 1 + count {
            return None;
        }
        let mut val = 0usize;
        for &b in &buf[1..1 + count] {
            val = (val << 8) | (b as usize);
        }
        Some((val, 1 + count))
    }
}

fn format_x509_time(s: &str) -> String {
    if s.is_ascii() && s.len() == 13 {
        // YYMMDDHHMMSSZ
        format!("20{}-{}-{} {}:{} UTC", &s[0..2], &s[2..4], &s[4..6], &s[6..8], &s[8..10])
    } else if s.is_ascii() && s.len() == 15 {
        // YYYYMMDDHHMMSSZ
        format!("{}-{}-{} {}:{} UTC", &s[0..4], &s[4..6], &s[6..8], &s[8..10], &s[10..12])
    } else {
        s.to_string()
    }
}

// =========================================================================
// C. Concurrent TCP Port & Service Banner Scanner (nmap-style audit)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanResult {
    pub port: u16,
    pub open: bool,
    pub latency_ms: u64,
    pub service: String,
    pub banner: String,
}

pub fn guess_service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS/TLS",
        445 => "SMB",
        465 => "SMTPS",
        587 => "Submission",
        993 => "IMAPS",
        1080 => "SOCKS5",
        1433 => "MSSQL",
        2375 => "Docker",
        3000 => "Dev-HTTP",
        3306 => "MySQL",
        3389 => "RDP",
        5000 => "HTTP-Alt",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        6443 => "K8s-API",
        7890 => "Proxy-Mixed",
        8000 | 8080 | 8081 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        8888 => "Proxy/HTTP",
        9090 => "Clash-API",
        9200 => "Elasticsearch",
        27017 => "MongoDB",
        _ => "TCP",
    }
}

pub async fn scan_tcp_ports(host: &str, ports: &[u16], timeout_ms: u64) -> Vec<PortScanResult> {
    let target = host.trim().to_string();
    let sem = Arc::new(Semaphore::new(64));
    let timeout = Duration::from_millis(timeout_ms.clamp(150, 5000));
    let mut handles = Vec::with_capacity(ports.len());

    for &port in ports {
        let host_c = target.clone();
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let started = Instant::now();
            let conn = tokio::time::timeout(timeout, TcpStream::connect((host_c.as_str(), port))).await;
            let latency_ms = started.elapsed().as_millis() as u64;
            match conn {
                Ok(Ok(mut stream)) => {
                    let mut banner = String::new();
                    let mut buf = [0u8; 256];
                    // Try reading immediate server banner (SSH, FTP, SMTP, MySQL, etc.).
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await
                    {
                        if n > 0 {
                            banner = sanitize_banner(&buf[..n]);
                        }
                    }
                    // If HTTP-like port returned no banner, send a minimal HEAD probe.
                    if banner.is_empty() && matches!(port, 80 | 3000 | 5000 | 8000 | 8080 | 8081 | 8888) {
                        let probe = format!("HEAD / HTTP/1.0\r\nHost: {}\r\n\r\n", host_c);
                        if stream.write_all(probe.as_bytes()).await.is_ok() {
                            if let Ok(Ok(n)) =
                                tokio::time::timeout(Duration::from_millis(450), stream.read(&mut buf))
                                    .await
                            {
                                if n > 0 {
                                    banner = sanitize_banner(&buf[..n]);
                                }
                            }
                        }
                    }
                    Some(PortScanResult {
                        port,
                        open: true,
                        latency_ms,
                        service: guess_service_name(port).into(),
                        banner,
                    })
                }
                _ => None,
            }
        }));
    }

    let mut open_ports = Vec::new();
    for h in handles {
        if let Ok(Some(res)) = h.await {
            open_ports.push(res);
        }
    }
    open_ports.sort_by_key(|r| r.port);
    open_ports
}

fn sanitize_banner(bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .map(|&b| {
            if b == b'\r' || b == b'\n' {
                ' '
            } else if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(96).collect()
}

// =========================================================================
// D. Raw Socket Client (nc / socat equivalent)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawSocketResult {
    pub latency_ms: u64,
    pub sent_bytes: usize,
    pub received_bytes: usize,
    pub response_text: String,
    pub response_hex: String,
}

pub async fn raw_socket_exchange(
    proto: &str,
    host: &str,
    port: u16,
    payload: &[u8],
    timeout_ms: u64,
) -> Result<RawSocketResult> {
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.clamp(300, 10000));
    let mut recv_buf = vec![0u8; 8192];

    let n = match proto.to_ascii_uppercase().as_str() {
        "UDP" => {
            let sock = UdpSocket::bind("0.0.0.0:0").await?;
            sock.connect((host, port)).await?;
            if !payload.is_empty() {
                sock.send(payload).await?;
            }
            match tokio::time::timeout(timeout, sock.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => bail!("UDP 接收错误: {}", e),
                Err(_) => 0,
            }
        }
        "TLS" => {
            crate::ca::ensure_crypto_provider();
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
            let cfg = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(cfg));
            let tcp = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??;
            let sni = ServerName::try_from(host.to_string()).context("无效 TLS 域名")?;
            let mut tls = tokio::time::timeout(timeout, connector.connect(sni, tcp)).await??;
            if !payload.is_empty() {
                tls.write_all(payload).await?;
            }
            match tokio::time::timeout(timeout, tls.read(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => bail!("TLS 读取错误: {}", e),
                Err(_) => 0,
            }
        }
        _ => {
            let mut tcp = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??;
            if !payload.is_empty() {
                tcp.write_all(payload).await?;
            }
            match tokio::time::timeout(timeout, tcp.read(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => bail!("TCP 读取错误: {}", e),
                Err(_) => 0,
            }
        }
    };

    let data = &recv_buf[..n];
    Ok(RawSocketResult {
        latency_ms: started.elapsed().as_millis() as u64,
        sent_bytes: payload.len(),
        received_bytes: n,
        response_text: String::from_utf8_lossy(data).to_string(),
        response_hex: format_hex_simple(data),
    })
}

fn format_hex_simple(data: &[u8]) -> String {
    data.chunks(16)
        .enumerate()
        .map(|(i, c)| {
            let h: Vec<String> = c.iter().map(|b| format!("{:02x}", b)).collect();
            let a: String = c
                .iter()
                .map(|b| if (0x20..=0x7e).contains(b) { *b as char } else { '.' })
                .collect();
            format!("{:04x}  {:<47}  {}", i * 16, h.join(" "), a)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// =========================================================================
// E. Active Local TCP Port Forwarder (ssh -L / socat equivalent)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForwardStatus {
    pub id: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub via_proxy: bool,
    pub active_conns: usize,
    pub total_bytes: u64,
}

struct PortForwardEntry {
    status: PortForwardStatus,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    total_bytes: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
pub struct PortForwardManager {
    entries: RwLock<HashMap<String, PortForwardEntry>>,
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_forward(
        &self,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
        proxy_socks_addr: Option<SocketAddr>,
    ) -> Result<String> {
        let id = format!("fwd-{}", local_port);
        // Stop any existing listener on the same local port before rebinding.
        self.stop_forward(&id);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .with_context(|| format!("无法监听本地端口 127.0.0.1:{}", local_port))?;
        let stop = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let total_bytes = Arc::new(AtomicU64::new(0));

        let stop_t = Arc::clone(&stop);
        let conns_t = Arc::clone(&active_conns);
        let bytes_t = Arc::clone(&total_bytes);
        let rhost_t = remote_host.clone();

        let task = tokio::spawn(async move {
            loop {
                if stop_t.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(Ok((mut inbound, _))) =
                    tokio::time::timeout(Duration::from_millis(400), listener.accept()).await
                else {
                    continue;
                };
                let rhost = rhost_t.clone();
                let conns = Arc::clone(&conns_t);
                let bytes = Arc::clone(&bytes_t);
                tokio::spawn(async move {
                    conns.fetch_add(1, Ordering::Relaxed);
                    let upstream = if let Some(socks) = proxy_socks_addr {
                        connect_via_socks5_noauth(socks, &rhost, remote_port).await
                    } else {
                        TcpStream::connect((rhost.as_str(), remote_port))
                            .await
                            .map_err(anyhow::Error::from)
                    };
                    if let Ok(mut out) = upstream {
                        if let Ok((up, down)) =
                            tokio::io::copy_bidirectional(&mut inbound, &mut out).await
                        {
                            bytes.fetch_add(up + down, Ordering::Relaxed);
                        }
                    }
                    conns.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });

        let status = PortForwardStatus {
            id: id.clone(),
            local_port,
            remote_host,
            remote_port,
            via_proxy: proxy_socks_addr.is_some(),
            active_conns: 0,
            total_bytes: 0,
        };

        if let Ok(mut map) = self.entries.write() {
            if let Some(old) = map.insert(
                id.clone(),
                PortForwardEntry {
                    status,
                    stop,
                    active_conns,
                    total_bytes,
                    task,
                },
            ) {
                old.stop.store(true, Ordering::Relaxed);
                old.task.abort();
            }
        }
        Ok(id)
    }

    pub fn stop_forward(&self, id: &str) -> bool {
        if let Ok(mut map) = self.entries.write() {
            if let Some(entry) = map.remove(id) {
                entry.stop.store(true, Ordering::Relaxed);
                entry.task.abort();
                return true;
            }
        }
        false
    }

    pub fn list(&self) -> Vec<PortForwardStatus> {
        let mut out = Vec::new();
        if let Ok(map) = self.entries.read() {
            for e in map.values() {
                let mut s = e.status.clone();
                s.active_conns = e.active_conns.load(Ordering::Relaxed);
                s.total_bytes = e.total_bytes.load(Ordering::Relaxed);
                out.push(s);
            }
        }
        out.sort_by_key(|s| s.local_port);
        out
    }
}

async fn connect_via_socks5_noauth(
    proxy_addr: SocketAddr,
    host: &str,
    port: u16,
) -> Result<TcpStream> {
    let mut s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 连接超时"))??;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut greet))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 握手超时"))??;
    if greet[0] != 0x05 || greet[1] != 0x00 {
        bail!("SOCKS5 握手失败");
    }
    let hb = host.as_bytes();
    if hb.len() > 255 {
        bail!("SOCKS5 目标域名过长 (>255 字节)");
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 CONNECT 超时"))??;
    if hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT 拒绝 ({})", hdr[1]);
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => 6,
    };
    let mut dummy = vec![0u8; skip];
    s.read_exact(&mut dummy).await?;
    Ok(s)
}

// =========================================================================
// F. Burp-Style HTTP Repeater
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepeaterRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepeaterResponse {
    pub status: u16,
    pub duration_ms: u64,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub size_bytes: usize,
}

pub async fn send_repeater_request(
    req_cfg: &RepeaterRequest,
    proxy_addr: Option<SocketAddr>,
) -> Result<RepeaterResponse> {
    crate::ca::ensure_crypto_provider();
    let parsed = Url::parse(req_cfg.url.trim()).context("无效的请求 URL（请包含 http:// 或 https://）")?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str().context("URL 缺少主机名")?.to_string();
    let port = parsed
        .port()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_q = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };
    let path_q = if path_q.is_empty() { "/".into() } else { path_q };
    let method = Method::from_bytes(req_cfg.method.trim().to_ascii_uppercase().as_bytes())
        .unwrap_or(Method::GET);

    let started = Instant::now();
    let mut builder = Request::builder()
        .method(method)
        .uri(if proxy_addr.is_some() && scheme == "http" {
            req_cfg.url.trim().to_string()
        } else {
            path_q
        })
        .header("host", &host)
        .header("connection", "close");

    for (k, v) in &req_cfg.headers {
        let kt = k.trim();
        if kt.is_empty() || kt.eq_ignore_ascii_case("host") || kt.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(kt.as_bytes()), HeaderValue::from_str(v.trim())) {
            builder = builder.header(hn, hv);
        }
    }
    let body_bytes = bytes::Bytes::from(req_cfg.body.clone());
    let req = builder.body(Full::new(body_bytes))?;

    let tcp = if let Some(paddr) = proxy_addr {
        let mut s = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(paddr)).await??;
        if scheme == "https" {
            let connect_req = format!(
                "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
                host, port, host, port
            );
            s.write_all(connect_req.as_bytes()).await?;
            let mut rbuf = [0u8; 1024];
            let n = s.read(&mut rbuf).await?;
            let head = String::from_utf8_lossy(&rbuf[..n]);
            if !head.contains(" 200") {
                bail!("代理 CONNECT 隧道失败: {}", head.lines().next().unwrap_or(""));
            }
        }
        s
    } else {
        tokio::time::timeout(
            Duration::from_secs(8),
            TcpStream::connect((host.as_str(), port)),
        )
        .await??
    };

    let resp = if scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let sni = ServerName::try_from(host.clone()).context("无效 TLS 域名")?;
        let tls = connector.connect(sni, tcp).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    };

    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let raw_body = resp.into_body().collect().await?.to_bytes();
    let duration_ms = started.elapsed().as_millis() as u64;
    let body_str = String::from_utf8_lossy(&raw_body).to_string();

    Ok(RepeaterResponse {
        status,
        duration_ms,
        headers,
        size_bytes: raw_body.len(),
        body: body_str,
    })
}

// =========================================================================
// G. CyberChef / Burp Decoder & Line-by-Line Diff Comparer
// =========================================================================

pub fn decode_transform(mode: &str, input: &str) -> std::result::Result<String, String> {
    let trimmed = input.trim();
    match mode {
        "b64_encode" => Ok(B64.encode(input.as_bytes())),
        "b64_decode" => {
            let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = B64
                .decode(&cleaned)
                .or_else(|_| B64_URL.decode(cleaned.trim_end_matches('=')))
                .map_err(|e| format!("Base64 解码失败: {}", e))?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        }
        "url_encode" => {
            let mut out = String::new();
            for b in input.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{:02X}", b));
                }
            }
            Ok(out)
        }
        "url_decode" => {
            let bytes = trimmed.as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                        out.push((h << 4) | l);
                        i += 3;
                        continue;
                    }
                } else if bytes[i] == b'+' {
                    out.push(b' ');
                    i += 1;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            Ok(String::from_utf8_lossy(&out).to_string())
        }
        "hex_encode" => Ok(input
            .bytes()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ")),
        "hex_decode" => {
            let clean: String = trimmed
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            if clean.len() % 2 != 0 {
                return Err("Hex 长度必须为偶数".into());
            }
            let mut out = Vec::with_capacity(clean.len() / 2);
            let bs = clean.as_bytes();
            let mut i = 0;
            while i + 1 < bs.len() {
                if let (Some(h), Some(l)) = (hex_val(bs[i]), hex_val(bs[i + 1])) {
                    out.push((h << 4) | l);
                }
                i += 2;
            }
            Ok(String::from_utf8_lossy(&out).to_string())
        }
        "jwt_decode" => {
            let parts: Vec<&str> = trimmed.split('.').collect();
            if parts.len() < 2 {
                return Err("无效的 JWT 格式（需要 header.payload[.signature]）".into());
            }
            let hdr_b = B64_URL
                .decode(parts[0].trim_end_matches('='))
                .map_err(|e| format!("JWT Header 解码失败: {}", e))?;
            let pay_b = B64_URL
                .decode(parts[1].trim_end_matches('='))
                .map_err(|e| format!("JWT Payload 解码失败: {}", e))?;
            let hdr_fmt = serde_json::from_slice::<serde_json::Value>(&hdr_b)
                .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
                .unwrap_or_else(|_| String::from_utf8_lossy(&hdr_b).to_string());
            let pay_val = serde_json::from_slice::<serde_json::Value>(&pay_b).ok();
            let pay_fmt = pay_val
                .as_ref()
                .map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
                .unwrap_or_else(|| String::from_utf8_lossy(&pay_b).to_string());
            let exp_note = pay_val
                .as_ref()
                .and_then(|v| v["exp"].as_i64())
                .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                .map(|dt| format!("\n\n[过期时间 exp]: {}", dt.format("%Y-%m-%d %H:%M:%S UTC")))
                .unwrap_or_default();
            Ok(format!(
                "=== HEADER ===\n{}\n\n=== PAYLOAD ===\n{}{}",
                hdr_fmt, pay_fmt, exp_note
            ))
        }
        "json_pretty" => {
            let val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| format!("JSON 解析失败: {}", e))?;
            Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
        }
        "sha256" => Ok(sha256_hex(input.as_bytes())),
        "md5" => Ok(md5_hex(input.as_bytes())),
        _ => Err(format!("未知转换模式: {}", mode)),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4) — zero extra dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{:08x}", v)).collect()
}

/// Pure-Rust MD5 (RFC 1321) — zero extra dependencies.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
        5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for v in [a0, b0, c0, d0] {
        for b in v.to_le_bytes() {
            out.push_str(&format!("{:02x}", b));
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: char, // ' ', '+', '-'
    pub text: String,
}

/// Computes a clean line-by-line LCS diff (capped at 400 lines per side for UI snappiness).
pub fn compute_line_diff(left: &str, right: &str) -> Vec<DiffLine> {
    let a: Vec<&str> = left.lines().take(400).collect();
    let b: Vec<&str> = right.lines().take(400).collect();
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffLine {
                kind: ' ',
                text: a[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffLine {
                kind: '-',
                text: a[i].to_string(),
            });
            i += 1;
        } else {
            out.push(DiffLine {
                kind: '+',
                text: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine {
            kind: '-',
            text: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        out.push(DiffLine {
            kind: '+',
            text: b[j].to_string(),
        });
        j += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_parses_dns_wire_packets() {
        let q = build_dns_query_packet("example.com", 1, 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80; // NOERROR
        resp[7] = 1; // ANCOUNT = 1
        resp.extend_from_slice(&[0xc0, 0x0c]); // ptr to qname
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&120u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // rdlen
        resp.extend_from_slice(&[93, 184, 216, 34]);
        let (rcode, answers) = parse_dns_response_packet(&resp);
        assert_eq!(rcode, "NOERROR");
        assert!(answers[0].contains("93.184.216.34"));
    }

    #[test]
    fn decoder_transforms_and_hashes_match_vectors() {
        assert_eq!(decode_transform("b64_encode", "netprism").unwrap(), "bmV0cHJpc20=");
        assert_eq!(decode_transform("b64_decode", "bmV0cHJpc20=").unwrap(), "netprism");
        assert_eq!(decode_transform("url_encode", "a b/c").unwrap(), "a%20b%2Fc");
        assert_eq!(decode_transform("url_decode", "a%20b%2Fc").unwrap(), "a b/c");
        assert_eq!(decode_transform("hex_decode", "68 69").unwrap(), "hi");
        assert_eq!(
            decode_transform("sha256", "abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            decode_transform("md5", "abc").unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        let jwt = format!(
            "{}.{}.sig",
            B64_URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
            B64_URL.encode(r#"{"sub":"geek","exp":1893456000}"#)
        );
        let decoded = decode_transform("jwt_decode", &jwt).unwrap();
        assert!(decoded.contains("geek"));
        assert!(decoded.contains("2030-01-01"));
    }

    #[test]
    fn computes_accurate_line_diff() {
        let diff = compute_line_diff("a\nb\nc", "a\nx\nc\nd");
        assert!(diff.iter().any(|l| l.kind == '-' && l.text == "b"));
        assert!(diff.iter().any(|l| l.kind == '+' && l.text == "x"));
        assert!(diff.iter().any(|l| l.kind == '+' && l.text == "d"));
    }

    #[tokio::test]
    async fn live_toolkit_scanner_socket_forward_and_repeater() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut s, _)) = server.accept().await {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("PING") {
                        let _ = s.write_all(b"PONG\r\n").await;
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"ok\":1}";
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });

        // 1. Port scanner
        let scanned = scan_tcp_ports("127.0.0.1", &[port], 800).await;
        assert_eq!(scanned.len(), 1);
        assert!(scanned[0].open);

        // 2. Raw TCP socket client
        let raw = raw_socket_exchange("TCP", "127.0.0.1", port, b"PING\r\n", 800)
            .await
            .unwrap();
        assert!(raw.response_text.contains("PONG"));

        // 3. Port forwarder
        let fwd_mgr = PortForwardManager::new();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_fwd_port = probe.local_addr().unwrap().port();
        drop(probe);
        let fid = fwd_mgr
            .start_forward(local_fwd_port, "127.0.0.1".into(), port, None)
            .await
            .unwrap();
        assert_eq!(fwd_mgr.list().len(), 1);

        // 4. Repeater via forwarded port
        let rep = send_repeater_request(
            &RepeaterRequest {
                method: "GET".into(),
                url: format!("http://127.0.0.1:{}/hello", local_fwd_port),
                headers: vec![("X-Test".into(), "1".into())],
                body: String::new(),
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(rep.status, 200);
        assert!(rep.body.contains("ok"));

        assert!(fwd_mgr.stop_forward(&fid));
        srv_task.abort();
    }
}
