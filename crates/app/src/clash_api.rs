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
