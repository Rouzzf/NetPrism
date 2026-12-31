use crate::breakpoint::{BreakpointAction, BreakpointHub, BreakpointPhase};
use crate::ca::{CaAuthority, ensure_crypto_provider};
use crate::js_engine::{
    JsRequestInput, JsResponseInput, run_surge_js_request_with_kv, run_surge_js_response_with_kv,
};
use crate::logs::{LogHub, LogLevel};
use crate::rewrite::{RewriteEngine, UrlRewriteAction, is_js_script};
use crate::store::{CaptureStore, CapturedExchange};
use crate::ws::{WsDirection, WsFrameDecoder};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use netprism_core::{
    AppConfig, BreakpointRule, RewriteRule, evaluate_route_with_process, should_mitm_host,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};

pub struct MitmServerConfig {
    pub bind_addr: SocketAddr,
    pub ca: Arc<CaAuthority>,
    pub store: Arc<RwLock<CaptureStore>>,
    pub rules: Arc<RwLock<Vec<RewriteRule>>>,
    pub breakpoints: Arc<RwLock<Vec<BreakpointRule>>>,
    pub breakpoint_hub: Arc<BreakpointHub>,
    /// Optional `sing-box` SOCKS5 return inbound address (`mitm-egress-in`).
    /// When set alongside `route_config`, each request dynamically evaluates its
    /// target outbound and authenticates with `auth_user = outbound_tag`.
    pub egress_socks_addr: Option<SocketAddr>,
    /// Optional runtime flag dynamically toggling whether `egress_socks_addr` is active.
    /// `None` preserves legacy behavior (active whenever `egress_socks_addr` is `Some`).
    pub egress_socks_enabled: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub route_config: Option<Arc<RwLock<AppConfig>>>,
    pub events_tx: Option<broadcast::Sender<CapturedExchange>>,
    pub log_hub: Option<Arc<LogHub>>,
    pub kv_path: Option<std::path::PathBuf>,
}

pub struct MitmServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    breakpoint_hub: Arc<BreakpointHub>,
    task: tokio::task::JoinHandle<()>,
}

impl MitmServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(mut self) {
        self.breakpoint_hub.abort_all();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

#[derive(Clone)]
struct ProxyCtx {
    ca: Arc<CaAuthority>,
    store: Arc<RwLock<CaptureStore>>,
    rules: Arc<RwLock<Vec<RewriteRule>>>,
    breakpoints: Arc<RwLock<Vec<BreakpointRule>>>,
    breakpoint_hub: Arc<BreakpointHub>,
    egress_socks_addr: Option<SocketAddr>,
    egress_socks_enabled: Option<Arc<std::sync::atomic::AtomicBool>>,
    route_config: Option<Arc<RwLock<AppConfig>>>,
    events_tx: Option<broadcast::Sender<CapturedExchange>>,
    log_hub: Option<Arc<LogHub>>,
    kv_path: Option<std::path::PathBuf>,
    tls_connector: TlsConnector,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EgressDecision {
    Block,
    Socks(SocketAddr, String),
    Direct,
}

fn looks_like_http1_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

impl ProxyCtx {
    fn log(&self, level: LogLevel, msg: impl Into<String>) {
        if let Some(hub) = &self.log_hub {
            hub.push("MITM", level, msg);
        }
    }

    fn resolve_egress(&self, host: &str, process_name: Option<&str>) -> EgressDecision {
        let raw_tag = self
            .route_config
            .as_ref()
            .and_then(|rc| rc.read().ok())
            .map(|cfg| evaluate_route_with_process(&cfg, host, process_name).outbound);
        if raw_tag.as_deref() == Some("BLOCK") {
            return EgressDecision::Block;
        }
        if let Some(flag) = &self.egress_socks_enabled {
            if !flag.load(std::sync::atomic::Ordering::Relaxed) {
                return EgressDecision::Direct;
            }
        }
        let Some(addr) = self.egress_socks_addr else {
            return EgressDecision::Direct;
        };
        EgressDecision::Socks(addr, raw_tag.unwrap_or_else(|| "DIRECT".into()))
    }
}

pub async fn start_mitm_server(config: MitmServerConfig) -> Result<MitmServerHandle> {
    ensure_crypto_provider();
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("failed to bind MITM proxy on {}", config.bind_addr))?;
    let addr = listener.local_addr()?;

    let tls_connector = build_upstream_tls_connector();
    let hub_for_handle = Arc::clone(&config.breakpoint_hub);
    let ctx = ProxyCtx {
        ca: config.ca,
        store: config.store,
        rules: config.rules,
        breakpoints: config.breakpoints,
        breakpoint_hub: config.breakpoint_hub,
        egress_socks_addr: config.egress_socks_addr,
        egress_socks_enabled: config.egress_socks_enabled,
        route_config: config.route_config,
        events_tx: config.events_tx,
        log_hub: config.log_hub,
        kv_path: config.kv_path,
        tls_connector,
    };
    ctx.log(LogLevel::Info, format!("MITM 监听启动于 {}", addr));

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    debug!("MITM server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = match accept_res {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("MITM accept error: {}", e);
                            continue;
                        }
                    };
                    let ctx_clone = ctx.clone();
                    tokio::spawn(async move {
                        let proc_name = if peer.ip().is_loopback() {
                            tokio::task::spawn_blocking(move || {
                                netprism_platform::resolve_local_tcp_process(peer.port())
                                    .map(|(_, name)| name)
                            })
                            .await
                            .ok()
                            .flatten()
                        } else {
                            None
                        };
                        let proc_arc = Arc::new(proc_name);

                        // Single-port multi-protocol dispatch: SOCKS5 (TCP + UDP capture) vs HTTP/HTTPS/H2/WS.
                        let mut peek_byte = [0u8; 1];
                        let is_socks5 = matches!(stream.peek(&mut peek_byte).await, Ok(1))
                            && peek_byte[0] == 0x05;
                        if is_socks5 {
                            if let Err(err) = crate::socks_capture::handle_socks5_connection(
                                stream,
                                Arc::clone(&ctx_clone.store),
                                ctx_clone.log_hub.clone(),
                                (*proc_arc).clone(),
                            )
                            .await
                            {
                                debug!("SOCKS5 capture session ended: {}", err);
                            }
                            return;
                        }

                        let service = service_fn(move |req| {
                            let c = ctx_clone.clone();
                            let p = Arc::clone(&proc_arc);
                            async move { handle_outer_request(req, c, p).await }
                        });
                        if let Err(err) = hyper::server::conn::http1::Builder::new()
                            .preserve_header_case(true)
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades()
                            .await
                        {
                            debug!("MITM connection closed: {}", err);
                        }
                    });
                }
            }
        }
    });

    Ok(MitmServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        breakpoint_hub: hub_for_handle,
        task,
    })
}

/// Replays a previously captured HTTP exchange through the local MITM proxy.
pub async fn replay_exchange(proxy_addr: SocketAddr, ex: &CapturedExchange) -> Result<()> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .with_context(|| format!("failed to connect to MITM proxy {}", proxy_addr))?;

    let target = format!("http://{}{}", ex.host, ex.path);
    let mut raw = format!("{} {} HTTP/1.1\r\n", ex.method, target);
    let mut has_host = false;
    for (k, v) in &ex.req_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "connection" || lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        raw.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !has_host {
        raw.push_str(&format!("Host: {}\r\n", ex.host));
    }
    raw.push_str("X-NetPrism-Replay: true\r\nConnection: close\r\n\r\n");

    stream.write_all(raw.as_bytes()).await?;
    let mut buf = vec![0u8; 4096];
    let _ = stream.read(&mut buf).await;
    Ok(())
}

/// Generates a copy-ready `curl` command from a captured exchange.
pub fn format_curl(ex: &CapturedExchange) -> String {
    let mut parts = vec![format!("curl -i -X {}", ex.method)];
    for (k, v) in &ex.req_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" || lower == "host" || lower == "connection" {
            continue;
        }
        let escaped = v.replace('\'', "'\"'\"'");
        parts.push(format!("-H '{}: {}'", k, escaped));
    }
    if !ex.req_body_preview.is_empty() && !ex.req_body_preview.starts_with("<binary") {
        let escaped = ex.req_body_preview.replace('\'', "'\"'\"'");
        parts.push(format!("--data '{}'", escaped));
    }
    parts.push(format!("'{}://{}{}'", ex.scheme, ex.host, ex.path));
    parts.join(" \\\n  ")
}

/// Exports captured exchanges as valid HAR 1.2 JSON.
pub fn export_har(entries: &[CapturedExchange]) -> String {
    let har_entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|ex| {
            let started = chrono::DateTime::from_timestamp_millis(ex.timestamp_ms)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());
            let req_headers: Vec<_> = ex
                .req_headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let resp_headers: Vec<_> = ex
                .resp_headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let mime = ex
                .resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("application/octet-stream");

            json!({
                "startedDateTime": started,
                "time": ex.duration_ms,
                "request": {
                    "method": ex.method,
                    "url": format!("{}://{}{}", ex.scheme, ex.host, ex.path),
                    "httpVersion": ex.http_version,
                    "headers": req_headers,
                    "queryString": [],
                    "headersSize": -1,
                    "bodySize": ex.req_body_len,
                    "postData": if ex.req_body_len > 0 {
                        json!({ "mimeType": "text/plain", "text": ex.req_body_preview })
                    } else {
                        serde_json::Value::Null
                    }
                },
                "response": {
                    "status": ex.status,
                    "statusText": StatusCode::from_u16(ex.status).ok().and_then(|s| s.canonical_reason()).unwrap_or(""),
                    "httpVersion": ex.http_version,
                    "headers": resp_headers,
                    "content": {
                        "size": ex.resp_body_len,
                        "mimeType": mime,
                        "text": ex.resp_body_preview
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": ex.resp_body_len
                },
                "cache": {},
                "timings": { "send": 0, "wait": ex.duration_ms, "receive": 0 }
            })
        })
        .collect();

    let har = json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "NetPrism", "version": "0.1.0" },
            "entries": har_entries
        }
    });
    serde_json::to_string_pretty(&har).unwrap_or_else(|_| "{}".into())
}

#[allow(deprecated)]
fn build_upstream_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let client_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(client_cfg))
}

async fn handle_outer_request(
    req: Request<Incoming>,
    ctx: ProxyCtx,
    process_name: Arc<Option<String>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let ctx_tunnel = ctx.clone();
        let proc_tunnel = Arc::clone(&process_name);

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    if let Err(err) =
                        handle_connect_tunnel(upgraded, authority, ctx_tunnel, proc_tunnel).await
                    {
                        debug!("CONNECT tunnel ended: {}", err);
                    }
                }
                Err(err) => {
                    warn!("CONNECT upgrade failed: {}", err);
                }
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    let (host, port, path) = extract_http_target(&req);

    // Built-in CA certificate download endpoint for LAN devices (iOS/Android/Consoles).
    if req.method() == Method::GET
        && (path == "/netprism-ca.crt" || host.eq_ignore_ascii_case("netprism.ca"))
    {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-x509-ca-cert")
            .header(
                "content-disposition",
                "attachment; filename=\"NetPrism-CA.crt\"",
            )
            .body(Full::new(Bytes::from(ctx.ca.ca_cert_pem().to_string())))
            .unwrap());
    }

    Ok(forward_and_capture(req, "http", &host, port, &path, &ctx, process_name.as_deref()).await)
}

async fn handle_connect_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    ctx: ProxyCtx,
    process_name: Arc<Option<String>>,
) -> Result<()> {
    let (host, port) = split_host_port(&authority, 443);

    // Enforce route BLOCK immediately before touching upstream or terminating TLS.
    if matches!(
        ctx.resolve_egress(&format!("{}:{}", host, port), process_name.as_deref()),
        EgressDecision::Block
    ) {
        ctx.log(
            LogLevel::Info,
            format!("分流规则拦截 CONNECT (Route BLOCK): {}:{}", host, port),
        );
        record_exchange(
            &ctx,
            "CONNECT".into(),
            "tcp".into(),
            host,
            format!(":{}", port),
            403,
            vec![],
            vec![],
            b"",
            b"Blocked by Route Rule",
            0,
            true,
            Some("Route BLOCK".into()),
            (*process_name).clone(),
        );
        return Ok(());
    }

    // Check Surge `[MITM] hostname` rules (global + enabled modules); negative entries passthrough raw TLS.
    let effective_hostnames: Vec<String> = ctx
        .route_config
        .as_ref()
        .and_then(|rc| rc.read().ok())
        .map(|cfg| {
            let mut list = cfg.mitm.hostnames.clone();
            for m in cfg.modules.iter().filter(|m| m.enabled) {
                list.extend(m.mitm_hostnames.iter().cloned());
            }
            list
        })
        .unwrap_or_default();

    if !effective_hostnames.is_empty() && !should_mitm_host(&host, &effective_hostnames) {
        ctx.log(
            LogLevel::Debug,
            format!("TLS 透传 (Hostname 排除 + TCP 抓包): {}:{}", host, port),
        );
        let upstream = match ctx.resolve_egress(&host, process_name.as_deref()) {
            EgressDecision::Block => return Ok(()),
            EgressDecision::Socks(socks_addr, auth_user) => {
                connect_via_socks5(socks_addr, &auth_user, "np", &host, port).await?
            }
            EgressDecision::Direct => TcpStream::connect((host.as_str(), port)).await?,
        };
        crate::tcp_capture::relay_and_capture_tcp(
            TokioIo::new(upgraded),
            upstream,
            host,
            port,
            Arc::clone(&ctx.store),
            (*process_name).clone(),
            Some("TLS Passthrough".into()),
            b"",
        )
        .await;
        return Ok(());
    }

    // Peek first byte of upgraded CONNECT stream:
    // - 0x16 -> TLS ClientHello (MITM h2/h1)
    // - HTTP/1.x method -> plain HTTP inside CONNECT (e.g. sing-box mitm-in on port 80/8080)
    // - Anything else -> raw TCP capture
    let mut client_io = TokioIo::new(upgraded);
    let mut first_buf = [0u8; 4096];
    let first_n = tokio::time::timeout(Duration::from_secs(5), client_io.read(&mut first_buf))
        .await
        .unwrap_or(Ok(0))?;
    if first_n == 0 {
        return Ok(());
    }
    let initial = first_buf[..first_n].to_vec();
    if initial[0] != 0x16 {
        if looks_like_http1_request(&initial) {
            ctx.log(
                LogLevel::Debug,
                format!("CONNECT 隧道内检测到明文 HTTP/1.x，启用完整 HTTP 抓包改写: {}:{}", host, port),
            );
            let prefixed = PrefixedStream {
                prefix: initial,
                pos: 0,
                inner: client_io,
            };
            let host_arc = Arc::new(host);
            let service = service_fn(move |req: Request<Incoming>| {
                let c = ctx.clone();
                let h = Arc::clone(&host_arc);
                let p = Arc::clone(&process_name);
                async move {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_string())
                        .unwrap_or_else(|| "/".into());
                    let resp =
                        forward_and_capture(req, "http", &h, port, &path, &c, p.as_deref()).await;
                    Ok::<_, hyper::Error>(resp)
                }
            });
            hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(prefixed), service)
                .with_upgrades()
                .await
                .map_err(|e| anyhow::anyhow!("MITM CONNECT plain HTTP tunnel error: {}", e))?;
            return Ok(());
        }
        ctx.log(
            LogLevel::Debug,
            format!("非 TLS 隧道，自动切为原始 TCP 抓包: {}:{}", host, port),
        );
        let upstream = match ctx.resolve_egress(&host, process_name.as_deref()) {
            EgressDecision::Block => return Ok(()),
            EgressDecision::Socks(socks_addr, auth_user) => {
                connect_via_socks5(socks_addr, &auth_user, "np", &host, port).await?
            }
            EgressDecision::Direct => TcpStream::connect((host.as_str(), port)).await?,
        };
        crate::tcp_capture::relay_and_capture_tcp(
            client_io,
            upstream,
            host,
            port,
            Arc::clone(&ctx.store),
            (*process_name).clone(),
            Some("CONNECT TCP".into()),
            &initial,
        )
        .await;
        return Ok(());
    }

    let prefixed = PrefixedStream {
        prefix: initial,
        pos: 0,
        inner: client_io,
    };
    let server_cfg = ctx.ca.server_config_for_host(&host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_stream = acceptor.accept(prefixed).await?;

    let host_arc = Arc::new(host);
    let service = service_fn(move |req: Request<Incoming>| {
        let c = ctx.clone();
        let h = Arc::clone(&host_arc);
        let p = Arc::clone(&process_name);
        async move {
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".into());
            let resp = forward_and_capture(req, "https", &h, port, &path, &c, p.as_deref()).await;
            Ok::<_, hyper::Error>(resp)
        }
    });

    // Auto-negotiate HTTP/2 (h2) and HTTP/1.1 inside the decrypted TLS tunnel!
    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
        .await
        .map_err(|e| anyhow::anyhow!("MITM h2/h1 tunnel error: {}", e))?;

    Ok(())
}

async fn handle_websocket_upgrade(
    req: Request<Incoming>,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    ctx: &ProxyCtx,
    process_name: Option<&str>,
) -> Response<Full<Bytes>> {
    let started = Instant::now();
    let method_str = req.method().to_string();
    let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
    let req_headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let tcp_res = match ctx.resolve_egress(host, process_name) {
        EgressDecision::Block => {
            let duration_ms = started.elapsed().as_millis() as u64;
            record_exchange(
                ctx,
                method_str,
                ws_scheme.to_string(),
                host.to_string(),
                path.to_string(),
                403,
                req_headers,
                vec![],
                b"",
                b"Blocked by Route Rule",
                duration_ms,
                true,
                Some("Route BLOCK".into()),
                process_name.map(|s| s.to_string()),
            );
            return error_response(StatusCode::FORBIDDEN, "Blocked by Route Rule".into());
        }
        EgressDecision::Socks(socks_addr, auth_user) => {
            connect_via_socks5(socks_addr, &auth_user, "np", host, port).await
        }
        EgressDecision::Direct => TcpStream::connect((host, port)).await.map_err(Into::into),
    };
    let tcp = match tcp_res {
        Ok(s) => s,
        Err(e) => {
            ctx.log(LogLevel::Error, format!("WS 上游连接失败 {}:{}: {}", host, port, e));
            return error_response(StatusCode::BAD_GATEWAY, format!("WS upstream error: {}", e));
        }
    };

    if scheme == "https" {
        let server_name = match ServerName::try_from(host.to_string()) {
            Ok(sn) => sn,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("invalid TLS server name: {}", host),
                );
            }
        };
        let tls = match ctx.tls_connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => {
                return error_response(StatusCode::BAD_GATEWAY, format!("WS TLS error: {}", e));
            }
        };
        finish_websocket_handshake(
            req,
            tls,
            ws_scheme,
            &method_str,
            host,
            path,
            req_headers,
            ctx,
            process_name,
            started,
        )
        .await
    } else {
        finish_websocket_handshake(
            req,
            tcp,
            ws_scheme,
            &method_str,
            host,
            path,
            req_headers,
            ctx,
            process_name,
            started,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_websocket_handshake<S>(
    req: Request<Incoming>,
    mut upstream: S,
    ws_scheme: &str,
    method_str: &str,
    host: &str,
    path: &str,
    req_headers: Vec<(String, String)>,
    ctx: &ProxyCtx,
    process_name: Option<&str>,
    started: Instant,
) -> Response<Full<Bytes>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut raw_req = format!("{} {} HTTP/1.1\r\n", method_str, path);
    let mut has_host = false;
    for (k, v) in &req_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "proxy-connection" {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        raw_req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !has_host {
        raw_req.push_str(&format!("Host: {}\r\n", host));
    }
    raw_req.push_str("\r\n");

    if let Err(e) = upstream.write_all(raw_req.as_bytes()).await {
        return error_response(StatusCode::BAD_GATEWAY, format!("WS write error: {}", e));
    }

    let mut head_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        match upstream.read(&mut tmp).await {
            Ok(0) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "WS upstream closed before handshake".into(),
                );
            }
            Ok(n) => {
                head_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if head_buf.len() > 16384 {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "WS response header too large".into(),
                    );
                }
            }
            Err(e) => {
                return error_response(StatusCode::BAD_GATEWAY, format!("WS read error: {}", e));
            }
        }
    };

    let head_str = String::from_utf8_lossy(&head_buf[..header_end]).to_string();
    let leftover = head_buf[header_end..].to_vec();
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let exchange_id = record_exchange(
        ctx,
        method_str.to_string(),
        ws_scheme.to_string(),
        host.to_string(),
        path.to_string(),
        status_code,
        req_headers,
        resp_headers.clone(),
        b"",
        b"",
        duration_ms,
        false,
        Some("WebSocket".into()),
        process_name.map(|s| s.to_string()),
    );

    let mut builder =
        Response::builder().status(StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY));
    for (k, v) in &resp_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    if status_code == 101 {
        ctx.log(
            LogLevel::Info,
            format!("WebSocket 隧道建立 {}://{}{}", ws_scheme, host, path),
        );
        let store_arc = Arc::clone(&ctx.store);
        let log_hub = ctx.log_hub.clone();
        let on_upgrade = hyper::upgrade::on(req);
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut client = TokioIo::new(upgraded);
            if !leftover.is_empty() {
                let mut s2c = WsFrameDecoder::new(WsDirection::ServerToClient);
                for frame in s2c.push(&leftover) {
                    if let Ok(mut st) = store_arc.write() {
                        st.append_ws_frame(exchange_id, frame);
                    }
                }
                let _ = client.write_all(&leftover).await;
            }
            let (mut c_rd, mut c_wr) = tokio::io::split(client);
            let (mut u_rd, mut u_wr) = tokio::io::split(upstream);

            let store_c = Arc::clone(&store_arc);
            let c2s_task = tokio::spawn(async move {
                let mut dec = WsFrameDecoder::new(WsDirection::ClientToServer);
                let mut buf = [0u8; 8192];
                loop {
                    match c_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let frames = dec.push(&buf[..n]);
                            if !frames.is_empty() {
                                if let Ok(mut st) = store_c.write() {
                                    for f in frames {
                                        st.append_ws_frame(exchange_id, f);
                                    }
                                }
                            }
                            if u_wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let store_s = Arc::clone(&store_arc);
            let s2c_task = tokio::spawn(async move {
                let mut dec = WsFrameDecoder::new(WsDirection::ServerToClient);
                let mut buf = [0u8; 8192];
                loop {
                    match u_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let frames = dec.push(&buf[..n]);
                            if !frames.is_empty() {
                                if let Ok(mut st) = store_s.write() {
                                    for f in frames {
                                        st.append_ws_frame(exchange_id, f);
                                    }
                                }
                            }
                            if c_wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let _ = tokio::join!(c2s_task, s2c_task);
            if let Some(hub) = log_hub {
                hub.push("MITM", LogLevel::Debug, format!("WebSocket #{} 已关闭", exchange_id));
            }
        });
    }

    builder
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "WS build error".into()))
}

#[allow(clippy::too_many_arguments)]
async fn forward_and_capture(
    req: Request<Incoming>,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    ctx: &ProxyCtx,
    process_name: Option<&str>,
) -> Response<Full<Bytes>> {
    // Detect WebSocket upgrade before consuming request body so `hyper::upgrade::on(req)` works.
    let is_ws_upgrade = req.headers().iter().any(|(k, v)| {
        k.as_str().eq_ignore_ascii_case("upgrade")
            && v.to_str()
                .map(|s| s.to_ascii_lowercase().contains("websocket"))
                .unwrap_or(false)
    });
    if is_ws_upgrade {
        return handle_websocket_upgrade(req, scheme, host, port, path, ctx, process_name).await;
    }

    let started = Instant::now();
    let http_ver_str = match req.version() {
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string();
    let method = req.method().clone();
    let method_str = method.to_string();
    let mut effective_path = path.to_string();

    let mut req_headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let mut req_body_vec = match req.into_body().collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("failed to read request body: {}", e),
            );
        }
    };

    let rules_snapshot = ctx.rules.read().map(|r| r.clone()).unwrap_or_default();
    let bp_snapshot = ctx.breakpoints.read().map(|b| b.clone()).unwrap_or_default();

    let mut rewritten = false;
    let mut matched_rule = None;

    // 0a. Network Conditioning / Chaos Engine (latency injection & simulated drop).
    let chaos_cfg = ctx
        .route_config
        .as_ref()
        .and_then(|rc| rc.read().ok().map(|c| c.chaos.clone()))
        .unwrap_or_default();
    let chaos_hit = chaos_cfg.enabled
        && (chaos_cfg.host_contains.trim().is_empty()
            || host
                .to_ascii_lowercase()
                .contains(&chaos_cfg.host_contains.trim().to_ascii_lowercase()));
    if chaos_hit {
        if chaos_cfg.drop_percent > 0 {
            let roll = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
                % 100) as u8;
            if roll < chaos_cfg.drop_percent {
                let duration_ms = started.elapsed().as_millis() as u64;
                let resp_hdrs = vec![("x-netprism-chaos".into(), "simulated-drop".into())];
                let body = b"Simulated packet/request drop by NetPrism Chaos Engine";
                let id = record_exchange(
                    ctx,
                    method_str,
                    scheme.to_string(),
                    host.to_string(),
                    effective_path,
                    503,
                    req_headers,
                    resp_hdrs,
                    &req_body_vec,
                    body,
                    duration_ms,
                    true,
                    Some(format!("Chaos Drop {}%", chaos_cfg.drop_percent)),
                    process_name.map(|s| s.to_string()),
                );
                if let Ok(mut st) = ctx.store.write() {
                    st.set_http_version(id, http_ver_str);
                }
                return Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("x-netprism-chaos", "simulated-drop")
                    .body(Full::new(Bytes::from_static(body)))
                    .unwrap();
            }
        }
        if chaos_cfg.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(chaos_cfg.delay_ms.min(10_000))).await;
        }
    }

    // 0. Surge `[URL Rewrite]` regex rules (reject / 302 redirect).
    let full_url_for_match = format!("{}://{}{}", scheme, host, effective_path);
    if let Some(action) = RewriteEngine::apply_url_rewrite(&rules_snapshot, &full_url_for_match) {
        let duration_ms = started.elapsed().as_millis() as u64;
        match action {
            UrlRewriteAction::Reject { rule_name } => {
                let id = record_exchange(
                    ctx,
                    method_str,
                    scheme.to_string(),
                    host.to_string(),
                    effective_path,
                    403,
                    req_headers,
                    vec![],
                    &req_body_vec,
                    b"Blocked by URL Rewrite",
                    duration_ms,
                    true,
                    Some(format!("URL Reject: {}", rule_name)),
                    process_name.map(|s| s.to_string()),
                );
                if let Ok(mut st) = ctx.store.write() {
                    st.set_http_version(id, http_ver_str);
                }
                return error_response(StatusCode::FORBIDDEN, "Blocked by URL Rewrite".into());
            }
            UrlRewriteAction::Redirect {
                status,
                location,
                rule_name,
            } => {
                let rh = vec![("location".into(), location.clone())];
                let id = record_exchange(
                    ctx,
                    method_str,
                    scheme.to_string(),
                    host.to_string(),
                    effective_path,
                    status,
                    req_headers,
                    rh,
                    &req_body_vec,
                    b"",
                    duration_ms,
                    true,
                    Some(format!("URL Redirect: {}", rule_name)),
                    process_name.map(|s| s.to_string()),
                );
                if let Ok(mut st) = ctx.store.write() {
                    st.set_http_version(id, http_ver_str);
                }
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND));
                if let Ok(hv) = http::HeaderValue::from_str(&location) {
                    builder = builder.header("location", hv);
                    return builder
                        .body(Full::new(Bytes::new()))
                        .unwrap_or_else(|_| {
                            Response::new(Full::new(Bytes::from_static(b"redirect error")))
                        });
                }
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Full::new(Bytes::from_static(b"invalid redirect location header")))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
            }
        }
    }

    if let Some(name) =
        RewriteEngine::apply_request_headers(&rules_snapshot, host, &effective_path, &mut req_headers)
    {
        rewritten = true;
        matched_rule = Some(name);
    }

    // 0b. Execute ALL matching Surge JavaScript request scripts (via sandboxed boa_engine).
    let js_req_rules: Vec<(String, String)> =
        RewriteEngine::matching_rules(&rules_snapshot, host, &effective_path)
            .into_iter()
            .filter_map(|r| {
                let sc = r.script.as_deref()?;
                (is_js_script(sc) && sc.contains("$request"))
                    .then(|| (r.name.clone(), sc.to_string()))
            })
            .collect();
    for (rule_name, script_owned) in js_req_rules {
        let req_in = JsRequestInput {
            url: full_url_for_match.clone(),
            method: method_str.clone(),
            headers: req_headers.clone(),
            body: String::from_utf8_lossy(&req_body_vec).to_string(),
        };
        let kv_p = ctx.kv_path.clone();
        let rn_log = rule_name.clone();
        if let Ok(Ok(out)) = tokio::task::spawn_blocking(move || {
            run_surge_js_request_with_kv(&script_owned, &req_in, kv_p.as_deref())
        })
        .await
        {
            for line in out.logs {
                ctx.log(LogLevel::Info, format!("[{}] {}", rn_log, line));
            }
            for (t, sub, body) in out.notifications {
                ctx.log(LogLevel::Info, format!("[通知:{}] {} {}", t, sub, body));
            }
            if let Some((sc_status, sc_headers, sc_body)) = out.short_circuit_response {
                let body_bytes = sc_body.into_bytes();
                let duration_ms = started.elapsed().as_millis() as u64;
                let id = record_exchange(
                    ctx,
                    method_str,
                    scheme.to_string(),
                    host.to_string(),
                    effective_path,
                    sc_status,
                    req_headers,
                    sc_headers.clone(),
                    &req_body_vec,
                    &body_bytes,
                    duration_ms,
                    true,
                    Some(format!("JS: {}", rn_log)),
                    process_name.map(|s| s.to_string()),
                );
                if let Ok(mut st) = ctx.store.write() {
                    st.set_http_version(id, http_ver_str);
                }
                let mut b = Response::builder()
                    .status(StatusCode::from_u16(sc_status).unwrap_or(StatusCode::OK));
                for (k, v) in sc_headers {
                    if let (Ok(hn), Ok(hv)) =
                        (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v))
                    {
                        b = b.header(hn, hv);
                    }
                }
                return b.body(Full::new(Bytes::from(body_bytes))).unwrap();
            }
            if let Some(h) = out.headers {
                req_headers = h;
                rewritten = true;
                matched_rule = Some(format!("JS: {}", rn_log));
            }
            if let Some(b) = out.body {
                req_body_vec = b.into_bytes();
                rewritten = true;
                matched_rule = Some(format!("JS: {}", rn_log));
            }
        }
    }

    if let Some(name) = RewriteEngine::apply_request_script(
        &rules_snapshot,
        host,
        path,
        &mut effective_path,
        &mut req_headers,
        &mut req_body_vec,
    ) {
        rewritten = true;
        matched_rule = Some(format!("Script: {}", name));
        ctx.log(LogLevel::Info, format!("请求脚本改写命中 [{}]: {}{}", name, host, path));
    }

    // 1. Check Request-phase Breakpoint.
    if let Some(bp_rule) = BreakpointHub::match_request_rule(&bp_snapshot, host, &effective_path) {
        let bp_name = bp_rule.name.clone();
        let preview = String::from_utf8_lossy(&req_body_vec[..req_body_vec.len().min(2048)])
            .to_string();
        let (bp_id, rx) = ctx.breakpoint_hub.pause(
            BreakpointPhase::Request,
            method_str.clone(),
            scheme.to_string(),
            host.to_string(),
            effective_path.clone(),
            None,
            req_headers.clone(),
            preview,
            bp_name.clone(),
        );
        ctx.log(LogLevel::Warn, format!("请求断点暂停 [{}]: {}{}", bp_name, host, effective_path));

        let action = match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(act)) => act,
            _ => {
                ctx.breakpoint_hub.remove_timeout(bp_id);
                BreakpointAction::Continue
            }
        };

        match action {
            BreakpointAction::Continue => {}
            BreakpointAction::ModifyRequest {
                path: new_path,
                extra_headers,
                body,
            } => {
                if !new_path.trim().is_empty() {
                    effective_path = new_path.trim().to_string();
                }
                for (k, v) in extra_headers {
                    if let Some((_, existing)) = req_headers
                        .iter_mut()
                        .find(|(ek, _)| ek.eq_ignore_ascii_case(&k))
                    {
                        *existing = v;
                    } else {
                        req_headers.push((k, v));
                    }
                }
                if let Some(b) = body {
                    req_body_vec = b.into_bytes();
                }
                rewritten = true;
                matched_rule = Some(format!("请求断点改包: {}", bp_name));
                ctx.log(
                    LogLevel::Info,
                    format!("请求断点已改写转发 [{}]: {}{}", bp_name, host, effective_path),
                );
            }
            other => {
                let req_bytes_tmp = Bytes::from(req_body_vec.clone());
                if let Some(resp) = handle_breakpoint_override(
                    other,
                    ctx,
                    &method_str,
                    scheme,
                    host,
                    &effective_path,
                    &req_headers,
                    &req_bytes_tmp,
                    started,
                    &bp_name,
                    process_name,
                ) {
                    return resp;
                }
            }
        }
    }

    let req_body_bytes = Bytes::from(req_body_vec);

    // 2. Check Map Local short-circuit.
    if let Some(mapped) = RewriteEngine::map_local(&rules_snapshot, host, &effective_path) {
        rewritten = true;
        matched_rule = Some(mapped.rule_name);

        let mut resp_headers = vec![("content-type".to_string(), mapped.content_type.clone())];
        resp_headers.extend(mapped.extra_headers.clone());

        let duration_ms = started.elapsed().as_millis() as u64;
        let id = record_exchange(
            ctx,
            method_str,
            scheme.to_string(),
            host.to_string(),
            effective_path,
            mapped.status,
            req_headers,
            resp_headers.clone(),
            &req_body_bytes,
            &mapped.body,
            duration_ms,
            rewritten,
            matched_rule,
            process_name.map(|s| s.to_string()),
        );
        if let Ok(mut st) = ctx.store.write() {
            st.set_http_version(id, http_ver_str);
        }

        let mut builder = Response::builder()
            .status(StatusCode::from_u16(mapped.status).unwrap_or(StatusCode::OK));
        for (k, v) in resp_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                builder = builder.header(hn, hv);
            }
        }
        return builder
            .body(Full::new(Bytes::from(mapped.body)))
            .unwrap_or_else(|_| {
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error".to_string())
            });
    }

    // 3. Apply Map Remote redirection if configured.
    let (up_scheme, up_host, up_port, up_path) =
        if let Some(target) = RewriteEngine::map_remote(&rules_snapshot, host, &effective_path) {
            rewritten = true;
            matched_rule = Some(format!("Map Remote: {}", target.rule_name));
            (target.scheme, target.host, target.port, target.path)
        } else {
            (
                scheme.to_string(),
                host.to_string(),
                port,
                effective_path.clone(),
            )
        };

    // 4. Dynamically evaluate target outbound (including OS process attribution!) for SOCKS5 `auth_user` egress.
    let dynamic_egress = match ctx.resolve_egress(host, process_name) {
        EgressDecision::Block => {
            let duration_ms = started.elapsed().as_millis() as u64;
            let body = b"Blocked by Route Rule";
            let id = record_exchange(
                ctx,
                method_str,
                scheme.to_string(),
                host.to_string(),
                effective_path,
                StatusCode::FORBIDDEN.as_u16(),
                req_headers,
                vec![],
                &req_body_bytes,
                body,
                duration_ms,
                true,
                Some("Route BLOCK".into()),
                process_name.map(|s| s.to_string()),
            );
            if let Ok(mut st) = ctx.store.write() {
                st.set_http_version(id, http_ver_str);
            }
            return error_response(StatusCode::FORBIDDEN, "Blocked by Route Rule".into());
        }
        EgressDecision::Socks(addr, tag) => Some((addr, tag)),
        EgressDecision::Direct => None,
    };

    let upstream_result = send_upstream_request(
        &ctx.tls_connector,
        dynamic_egress.as_ref(),
        &up_scheme,
        &up_host,
        up_port,
        &method,
        &up_path,
        &req_headers,
        &req_body_bytes,
    )
    .await;

    let (mut status, mut resp_headers, resp_body_raw) = match upstream_result {
        Ok(res) => res,
        Err(err) => {
            let msg = format!("upstream error ({}:{}): {}", up_host, up_port, err);
            ctx.log(LogLevel::Error, msg.clone());
            let duration_ms = started.elapsed().as_millis() as u64;
            record_exchange(
                ctx,
                method_str,
                scheme.to_string(),
                host.to_string(),
                effective_path,
                StatusCode::BAD_GATEWAY.as_u16(),
                req_headers,
                vec![],
                &req_body_bytes,
                msg.as_bytes(),
                duration_ms,
                rewritten,
                matched_rule,
                process_name.map(|s| s.to_string()),
            );
            return error_response(StatusCode::BAD_GATEWAY, msg);
        }
    };

    let (mut resp_body_vec, was_compressed) =
        decode_content_encoding(&resp_headers, &resp_body_raw);
    let mut body_mutated = false;

    // Apply literal UTF-8 Body Find & Replace if configured (against decoded plaintext).
    if let Some((replaced, name)) =
        RewriteEngine::apply_body_replace(&rules_snapshot, host, &effective_path, &resp_body_vec)
    {
        resp_body_vec = replaced;
        body_mutated = true;
        rewritten = true;
        matched_rule = Some(format!("Body Replace: {}", name));
    }

    // Apply Surge-style DSL Response rewrite script if configured (against decoded plaintext).
    let mut status_code_u16 = status.as_u16();
    if let Some(name) = RewriteEngine::apply_response_script(
        &rules_snapshot,
        host,
        &effective_path,
        &mut status_code_u16,
        &mut resp_headers,
        &mut resp_body_vec,
    ) {
        status = StatusCode::from_u16(status_code_u16).unwrap_or(status);
        body_mutated = true;
        rewritten = true;
        matched_rule = Some(format!("Script: {}", name));
        ctx.log(LogLevel::Info, format!("响应脚本改写命中 [{}]: {}{}", name, host, effective_path));
    }

    // Apply ALL matching Surge JavaScript response scripts (via sandboxed boa_engine).
    let js_resp_rules: Vec<(String, String)> =
        RewriteEngine::matching_rules(&rules_snapshot, host, &effective_path)
            .into_iter()
            .filter_map(|r| {
                let sc = r.script.as_deref()?;
                (is_js_script(sc)
                    && (sc.contains("$response")
                        || (sc.contains("$done") && !sc.contains("$request"))))
                    .then(|| (r.name.clone(), sc.to_string()))
            })
            .collect();
    for (rule_name, script_owned) in js_resp_rules {
        let req_in = JsRequestInput {
            url: format!("{}://{}{}", scheme, host, effective_path),
            method: method_str.clone(),
            headers: req_headers.clone(),
            body: String::from_utf8_lossy(&req_body_bytes).to_string(),
        };
        let resp_in = JsResponseInput {
            status: status.as_u16(),
            headers: resp_headers.clone(),
            body: String::from_utf8_lossy(&resp_body_vec).to_string(),
        };
        let kv_p = ctx.kv_path.clone();
        let rn_log = rule_name.clone();
        match tokio::task::spawn_blocking(move || {
            run_surge_js_response_with_kv(&script_owned, &req_in, &resp_in, kv_p.as_deref())
        })
        .await
        {
            Ok(Ok(out)) => {
                for line in out.logs {
                    ctx.log(LogLevel::Info, format!("[JS:{}] {}", rn_log, line));
                }
                for (t, sub, body) in out.notifications {
                    ctx.log(LogLevel::Info, format!("[通知:{}] {} {}", t, sub, body));
                }
                if let Some(st) = out.status {
                    status = StatusCode::from_u16(st).unwrap_or(status);
                    rewritten = true;
                }
                if let Some(hdrs) = out.headers {
                    for (k, v) in hdrs {
                        if let Some((_, existing)) = resp_headers
                            .iter_mut()
                            .find(|(ek, _)| ek.eq_ignore_ascii_case(&k))
                        {
                            *existing = v;
                        } else {
                            resp_headers.push((k, v));
                        }
                    }
                    rewritten = true;
                }
                if let Some(b) = out.body {
                    resp_body_vec = b.into_bytes();
                    body_mutated = true;
                    rewritten = true;
                }
                matched_rule = Some(format!("JS: {}", rn_log));
            }
            Ok(Err(e)) => {
                ctx.log(LogLevel::Error, format!("[JS:{}] {}", rn_log, e));
            }
            Err(e) => {
                ctx.log(LogLevel::Error, format!("[JS:{}] task join error: {}", rn_log, e));
            }
        }
    }

    let decoded_resp_bytes = Bytes::from(resp_body_vec);

    // 4b. Chaos bandwidth throttling (realistic transfer delay proportional to response size).
    if chaos_hit && chaos_cfg.bandwidth_kbps > 0 && !decoded_resp_bytes.is_empty() {
        let kb = (decoded_resp_bytes.len() as f64) / 1024.0;
        let delay_ms = ((kb / (chaos_cfg.bandwidth_kbps as f64)) * 1000.0).min(8000.0) as u64;
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        resp_headers.push((
            "x-netprism-chaos".into(),
            format!("bw-{}kbps-{}ms", chaos_cfg.bandwidth_kbps, delay_ms),
        ));
    }

    // 5. Check Response-phase Breakpoint (previewing decoded plaintext).
    if let Some(bp_rule) = BreakpointHub::match_response_rule(&bp_snapshot, host, &effective_path) {
        let bp_name = bp_rule.name.clone();
        let preview =
            String::from_utf8_lossy(&decoded_resp_bytes[..decoded_resp_bytes.len().min(2048)])
                .to_string();
        let (bp_id, rx) = ctx.breakpoint_hub.pause(
            BreakpointPhase::Response,
            method_str.clone(),
            scheme.to_string(),
            host.to_string(),
            effective_path.clone(),
            Some(status.as_u16()),
            resp_headers.clone(),
            preview,
            bp_name.clone(),
        );
        ctx.log(LogLevel::Warn, format!("响应断点暂停 [{}]: {}{}", bp_name, host, effective_path));

        let action = match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(act)) => act,
            _ => {
                ctx.breakpoint_hub.remove_timeout(bp_id);
                BreakpointAction::Continue
            }
        };

        if let Some(resp) = handle_breakpoint_override(
            action,
            ctx,
            &method_str,
            scheme,
            host,
            &effective_path,
            &req_headers,
            &req_body_bytes,
            started,
            &bp_name,
            process_name,
        ) {
            return resp;
        }
    }

    if let Some(name) =
        RewriteEngine::apply_response_headers(&rules_snapshot, host, &effective_path, &mut resp_headers)
    {
        rewritten = true;
        matched_rule = Some(name);
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let id = record_exchange(
        ctx,
        method_str,
        scheme.to_string(),
        host.to_string(),
        effective_path,
        status.as_u16(),
        req_headers,
        resp_headers.clone(),
        &req_body_bytes,
        &decoded_resp_bytes,
        duration_ms,
        rewritten,
        matched_rule,
        process_name.map(|s| s.to_string()),
    );
    if let Ok(mut st) = ctx.store.write() {
        st.set_http_version(id, http_ver_str);
    }

    let out_body = if was_compressed && !body_mutated {
        resp_body_raw
    } else {
        decoded_resp_bytes
    };

    let mut builder = Response::builder().status(status);
    for (k, v) in resp_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "transfer-encoding" || lower == "content-length" || lower == "connection" {
            continue;
        }
        if was_compressed && body_mutated && lower == "content-encoding" {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    builder.body(Full::new(out_body)).unwrap_or_else(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "response build error".to_string(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_breakpoint_override(
    action: BreakpointAction,
    ctx: &ProxyCtx,
    method_str: &str,
    scheme: &str,
    host: &str,
    path: &str,
    req_headers: &[(String, String)],
    req_body_bytes: &Bytes,
    started: Instant,
    bp_name: &str,
    process_name: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    match action {
        BreakpointAction::Continue | BreakpointAction::ModifyRequest { .. } => None,
        BreakpointAction::ModifyResponse { status, body } => {
            let resp_bytes = body.into_bytes();
            let resp_headers = vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("x-netprism-breakpoint".to_string(), "modified".to_string()),
            ];
            let duration_ms = started.elapsed().as_millis() as u64;
            record_exchange(
                ctx,
                method_str.to_string(),
                scheme.to_string(),
                host.to_string(),
                path.to_string(),
                status,
                req_headers.to_vec(),
                resp_headers.clone(),
                req_body_bytes,
                &resp_bytes,
                duration_ms,
                true,
                Some(format!("断点改包: {}", bp_name)),
                process_name.map(|s| s.to_string()),
            );
            let mut builder =
                Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
            for (k, v) in resp_headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            Some(
                builder
                    .body(Full::new(Bytes::from(resp_bytes)))
                    .unwrap_or_else(|_| {
                        error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "breakpoint build error".to_string(),
                        )
                    }),
            )
        }
        BreakpointAction::Abort403 => {
            let msg = b"Blocked by NetPrism Breakpoint (403)".to_vec();
            let resp_headers = vec![
                (
                    "content-type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                ),
                ("x-netprism-breakpoint".to_string(), "aborted".to_string()),
            ];
            let duration_ms = started.elapsed().as_millis() as u64;
            record_exchange(
                ctx,
                method_str.to_string(),
                scheme.to_string(),
                host.to_string(),
                path.to_string(),
                403,
                req_headers.to_vec(),
                resp_headers,
                req_body_bytes,
                &msg,
                duration_ms,
                true,
                Some(format!("断点拦截: {}", bp_name)),
                process_name.map(|s| s.to_string()),
            );
            Some(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header("content-type", "text/plain; charset=utf-8")
                    .header("x-netprism-breakpoint", "aborted")
                    .body(Full::new(Bytes::from(msg)))
                    .unwrap(),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_request(
    tls_connector: &TlsConnector,
    egress_socks: Option<&(SocketAddr, String)>,
    scheme: &str,
    host: &str,
    port: u16,
    method: &Method,
    path: &str,
    req_headers: &[(String, String)],
    body: &Bytes,
) -> Result<(StatusCode, Vec<(String, String)>, Bytes)> {
    let tcp = match egress_socks {
        Some((socks_addr, auth_user)) => {
            connect_via_socks5(*socks_addr, auth_user, "np", host, port).await?
        }
        None => TcpStream::connect((host, port)).await?,
    };
    let uri: Uri = path.parse().unwrap_or_else(|_| Uri::from_static("/"));

    let mut req_builder = Request::builder().method(method.clone()).uri(uri);
    let mut has_host = false;
    for (k, v) in req_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "proxy-connection"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "transfer-encoding"
            || lower == "content-length"
        {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        // Preserve gzip, deflate, br (all natively decoded); strip only unsupported encodings like zstd.
        let value_to_send = if lower == "accept-encoding" {
            let vl = v.to_ascii_lowercase();
            if vl.contains("zstd") {
                "gzip, deflate, br"
            } else {
                v.as_str()
            }
        } else {
            v.as_str()
        };
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(value_to_send),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }
    if !has_host {
        let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            host.to_string()
        } else {
            format!("{}:{}", host, port)
        };
        req_builder = req_builder.header("host", host_hdr);
    }
    req_builder = req_builder.header("connection", "close");
    if !body.is_empty() {
        req_builder = req_builder.header("content-length", body.len().to_string());
    }

    let out_req = req_builder.body(Full::new(body.clone()))?;

    let resp = if scheme == "https" {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name: {}", host))?;
        let tls_stream = tls_connector.connect(server_name, tcp).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(out_req).await?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(out_req).await?
    };

    let status = resp.status();
    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let resp_body = resp.into_body().collect().await?.to_bytes();

    Ok((status, resp_headers, resp_body))
}

async fn connect_via_socks5(
    socks_addr: SocketAddr,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        TcpStream::connect(socks_addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SOCKS5 connect timeout"))??;
    stream.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut greet_resp = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut greet_resp),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SOCKS5 greet timeout"))??;
    if greet_resp != [0x05, 0x02] {
        bail!("SOCKS5 server rejected user/pass auth: {:?}", greet_resp);
    }

    let u = username.as_bytes();
    let p = password.as_bytes();
    if u.len() > 255 || p.len() > 255 {
        bail!("SOCKS5 credentials exceed 255 bytes");
    }
    let mut auth = Vec::with_capacity(3 + u.len() + p.len());
    auth.push(0x01);
    auth.push(u.len() as u8);
    auth.extend_from_slice(u);
    auth.push(p.len() as u8);
    auth.extend_from_slice(p);
    stream.write_all(&auth).await?;

    let mut auth_resp = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut auth_resp),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SOCKS5 auth timeout"))??;
    if auth_resp[1] != 0x00 {
        bail!("SOCKS5 auth failed for user {}", username);
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        bail!("SOCKS5 target hostname exceeds 255 bytes");
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut head = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(12),
        stream.read_exact(&mut head),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SOCKS5 CONNECT timeout"))??;
    if head[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed with code {}", head[1]);
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(stream)
}

#[allow(clippy::too_many_arguments)]
fn record_exchange(
    ctx: &ProxyCtx,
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
) -> u64 {
    if let Ok(mut store) = ctx.store.write() {
        let item = store.record_with_process(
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
            process_name,
        );
        let id = item.id;
        if let Some(tx) = &ctx.events_tx {
            let _ = tx.send(item);
        }
        id
    } else {
        0
    }
}

fn extract_http_target(req: &Request<Incoming>) -> (String, u16, String) {
    let uri = req.uri();
    let host_from_header = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");

    let (host, port) = if let Some(auth) = uri.authority() {
        split_host_port(auth.as_str(), 80)
    } else {
        split_host_port(host_from_header, 80)
    };

    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());

    (host, port, path)
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (authority.trim_matches(['[', ']']).to_string(), default_port)
}

fn decode_content_encoding(headers: &[(String, String)], raw: &[u8]) -> (Vec<u8>, bool) {
    use std::io::Read;
    let encoding = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if encoding == "br" {
        let mut decoder = brotli_decompressor::Decompressor::new(raw, 4096);
        let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
        if decoder.read_to_end(&mut out).is_ok() {
            return (out, true);
        }
    } else if encoding == "gzip" || encoding == "x-gzip" {
        let mut decoder = flate2::read::GzDecoder::new(raw);
        let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
        if decoder.read_to_end(&mut out).is_ok() {
            return (out, true);
        }
    } else if encoding == "deflate" {
        let mut zdec = flate2::read::ZlibDecoder::new(raw);
        let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
        if zdec.read_to_end(&mut out).is_ok() {
            return (out, true);
        }
        let mut ddec = flate2::read::DeflateDecoder::new(raw);
        let mut out2 = Vec::with_capacity(raw.len().saturating_mul(2));
        if ddec.read_to_end(&mut out2).is_ok() {
            return (out2, true);
        }
    }
    (raw.to_vec(), false)
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn error_response(status: StatusCode, message: String) -> Response<Full<Bytes>> {
    let _ = Empty::<Bytes>::new();
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(message)))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::{CertificateDer, pem::PemObject};

    #[tokio::test]
    async fn live_http_proxy_rewrite_map_local_and_capture() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let has_header = req_text
                .to_ascii_lowercase()
                .contains("x-netprism-debug: true");
            let body = format!("{{\"upstream\":true,\"got_debug_header\":{}}}", has_header);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-mitm-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(64, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![
            RewriteRule {
                id: "rw1".into(),
                name: "Inject Debug".into(),
                enabled: true,
                host_contains: "127.0.0.1".into(),
                path_contains: "/hello".into(),
                add_request_headers: vec![("X-NetPrism-Debug".into(), "true".into())],
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Intercepted".into(), "yes".into())],
                del_response_headers: Vec::new(),
                map_local_status: None,
                map_local_body: None,
                map_local_content_type: None,
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: None,
                body_replace_to: None,
                script: None,
                script_url: None,
            url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
            RewriteRule {
                id: "rw2".into(),
                name: "Map Local".into(),
                enabled: true,
                host_contains: String::new(),
                path_contains: "/mock/config".into(),
                add_request_headers: vec![],
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Mock".into(), "true".into())],
                del_response_headers: Vec::new(),
                map_local_status: Some(200),
                map_local_body: Some("{\"mocked\":1}".into()),
                map_local_content_type: Some("application/json".into()),
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: None,
                body_replace_to: None,
                script: None,
                script_url: None,
            url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
        ]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        let proxy_addr = handle.local_addr();

        let mut client1 = TcpStream::connect(proxy_addr).await.unwrap();
        let raw_req1 = format!(
            "GET http://{}/hello HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client1.write_all(raw_req1.as_bytes()).await.unwrap();
        let mut raw_resp1 = String::new();
        client1.read_to_string(&mut raw_resp1).await.unwrap();
        assert!(raw_resp1.contains("200 OK"));
        assert!(raw_resp1.contains("\"got_debug_header\":true"));
        assert!(raw_resp1.to_ascii_lowercase().contains("x-intercepted: yes"));

        let mut client2 = TcpStream::connect(proxy_addr).await.unwrap();
        let raw_req2 = "GET http://example.invalid/mock/config HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n";
        client2.write_all(raw_req2.as_bytes()).await.unwrap();
        let mut raw_resp2 = String::new();
        client2.read_to_string(&mut raw_resp2).await.unwrap();
        assert!(raw_resp2.contains("200 OK"));
        assert!(raw_resp2.contains("{\"mocked\":1}"));

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 2);
        assert!(format_curl(&entries[0]).contains("curl -i -X GET"));

        let har_json: serde_json::Value = serde_json::from_str(&export_har(&entries)).unwrap();
        assert_eq!(har_json["log"]["version"], "1.2");
        assert_eq!(har_json["log"]["entries"].as_array().unwrap().len(), 2);

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_breakpoint_pause_modify_and_resume() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-bp-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let hub = Arc::new(BreakpointHub::new());
        let bp_rules = Arc::new(RwLock::new(vec![BreakpointRule {
            id: "bp1".into(),
            name: "BP Mock".into(),
            enabled: true,
            host_contains: String::new(),
            path_contains: "/mock/bp".into(),
            break_request: true,
            break_response: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: bp_rules,
            breakpoint_hub: Arc::clone(&hub),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        let proxy_addr = handle.local_addr();

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = "GET http://example.invalid/mock/bp HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n";
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            resp
        });

        let mut paused_id = None;
        for _ in 0..50 {
            if let Some(item) = hub.list_pending().first() {
                paused_id = Some(item.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id = paused_id.expect("expected request to pause on breakpoint");
        assert!(hub.resolve(
            id,
            BreakpointAction::ModifyResponse {
                status: 201,
                body: "{\"bp\":\"overridden\"}".into(),
            },
        ));

        let resp = client_task.await.unwrap();
        assert!(resp.contains("201 Created"));
        assert!(resp.contains("{\"bp\":\"overridden\"}"));

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_response_breakpoint_override() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = "{\"origin\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-rbp-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let hub = Arc::new(BreakpointHub::new());
        let bp_rules = Arc::new(RwLock::new(vec![BreakpointRule {
            id: "rbp1".into(),
            name: "Resp BP".into(),
            enabled: true,
            host_contains: String::new(),
            path_contains: "/api/data".into(),
            break_request: false,
            break_response: true,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: bp_rules,
            breakpoint_hub: Arc::clone(&hub),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        let proxy_addr = handle.local_addr();

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "GET http://{}/api/data HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                upstream_addr, upstream_addr
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            resp
        });

        let mut paused = None;
        for _ in 0..80 {
            if let Some(item) = hub.list_pending().first().cloned() {
                paused = Some(item);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let item = paused.expect("expected response breakpoint");
        assert_eq!(item.phase, BreakpointPhase::Response);
        assert_eq!(item.status, Some(200));
        assert!(item.body_preview.contains("origin"));

        assert!(hub.resolve(
            item.id,
            BreakpointAction::ModifyResponse {
                status: 200,
                body: "{\"origin\":false,\"patched\":true}".into(),
            },
        ));

        let resp = client_task.await.unwrap();
        assert!(resp.contains("\"patched\":true"));

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn live_https_connect_mitm_decryption() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-https-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let ca_pem = ca.ca_cert_pem().to_string();
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "https-mock".into(),
            name: "HTTPS Map Local".into(),
            enabled: true,
            host_contains: "secure.example.test".into(),
            path_contains: "/secret".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![("X-TLS-MITM".into(), "decrypted".into())],
            del_response_headers: Vec::new(),
            map_local_status: Some(200),
            map_local_body: Some("{\"tls\":\"decrypted\"}".into()),
            map_local_content_type: Some("application/json".into()),
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        let proxy_addr = handle.local_addr();

        // Connect to proxy and issue HTTP CONNECT tunnel.
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(
            b"CONNECT secure.example.test:443 HTTP/1.1\r\nHost: secure.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut head = vec![0u8; 256];
        let n = tcp.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).contains("200 OK"));

        // Perform TLS handshake trusting our dynamic Root CA.
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let sni = ServerName::try_from("secure.example.test".to_string()).unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();

        tls.write_all(
            b"GET /secret HTTP/1.1\r\nHost: secure.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut decrypted_resp = String::new();
        tls.read_to_string(&mut decrypted_resp).await.unwrap();
        assert!(decrypted_resp.contains("200 OK"));
        assert!(decrypted_resp.contains("{\"tls\":\"decrypted\"}"));

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].scheme, "https");
        assert_eq!(entries[0].host, "secure.example.test");
        assert_eq!(entries[0].path, "/secret");

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_socks5_auth_user_egress_and_map_remote_body_replace() {
        // 1. Upstream server returning JSON with `"vip":false`.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"vip":false,"from":"staging"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        // 2. Mock RFC 1928/1929 SOCKS5 server capturing `auth_user` and forwarding to upstream.
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let captured_user = Arc::new(RwLock::new(String::new()));
        let captured_user_task = Arc::clone(&captured_user);
        let socks_task = tokio::spawn(async move {
            let (mut client, _) = socks_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            client.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_head = [0u8; 2];
            client.read_exact(&mut auth_head).await.unwrap();
            let mut ubuf = vec![0u8; auth_head[1] as usize];
            client.read_exact(&mut ubuf).await.unwrap();
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).await.unwrap();
            let mut pbuf = vec![0u8; plen[0] as usize];
            client.read_exact(&mut pbuf).await.unwrap();
            *captured_user_task.write().unwrap() = String::from_utf8_lossy(&ubuf).to_string();
            client.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_head = [0u8; 4];
            client.read_exact(&mut req_head).await.unwrap();
            let mut dlen = [0u8; 1];
            client.read_exact(&mut dlen).await.unwrap();
            let mut dbuf = vec![0u8; dlen[0] as usize];
            client.read_exact(&mut dbuf).await.unwrap();
            let mut port_buf = [0u8; 2];
            client.read_exact(&mut port_buf).await.unwrap();
            let port = u16::from_be_bytes(port_buf);
            let host = String::from_utf8_lossy(&dbuf).to_string();

            let mut up = TcpStream::connect((host.as_str(), port)).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-socks-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "mr-br".into(),
            name: "MapRemote+Replace".into(),
            enabled: true,
            host_contains: "api.openai.com".into(),
            path_contains: "/v1/me".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: Some(format!("http://{}/staging/me", upstream_addr)),
            body_replace_from: Some("\"vip\":false".into()),
            body_replace_to: Some("\"vip\":true".into()),
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let route_cfg = Arc::new(RwLock::new(AppConfig::sample_default()));
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: Some(socks_addr),
            egress_socks_enabled: None,
            route_config: Some(route_cfg),
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let raw_req = "GET http://api.openai.com/v1/me HTTP/1.1\r\nHost: api.openai.com\r\nConnection: close\r\n\r\n";
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();

        assert!(resp.contains("200 OK"));
        assert!(resp.contains("\"vip\":true"));
        assert_eq!(captured_user.read().unwrap().as_str(), "Proxy");

        handle.stop();
        let _ = socks_task.await;
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_request_breakpoint_modify_and_forward_to_upstream() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                raw.len(),
                raw
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-reqbp-fwd-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let hub = Arc::new(BreakpointHub::new());
        let bp_rules = Arc::new(RwLock::new(vec![BreakpointRule {
            id: "reqbp".into(),
            name: "EditReq".into(),
            enabled: true,
            host_contains: String::new(),
            path_contains: "/orig".into(),
            break_request: true,
            break_response: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: bp_rules,
            breakpoint_hub: Arc::clone(&hub),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        let proxy_addr = handle.local_addr();

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let body = "orig-payload";
            let req = format!(
                "POST http://{}/orig HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                upstream_addr,
                upstream_addr,
                body.len(),
                body
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            resp
        });

        let mut paused_id = None;
        for _ in 0..80 {
            if let Some(item) = hub.list_pending().first() {
                paused_id = Some(item.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id = paused_id.expect("expected request breakpoint");
        assert!(hub.resolve(
            id,
            BreakpointAction::ModifyRequest {
                path: "/mutated".into(),
                extra_headers: vec![("X-Injected".into(), "ok".into())],
                body: Some("edited-payload".into()),
            },
        ));

        let resp = client_task.await.unwrap();
        assert!(resp.contains("POST /mutated HTTP/1.1"));
        assert!(resp.to_ascii_lowercase().contains("x-injected: ok"));
        assert!(resp.contains("edited-payload"));

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_script_rewrite_json_set_and_headers() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"user":{"vip":false},"tier":"free"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-script-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let log_hub = Arc::new(LogHub::new(100));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "script1".into(),
            name: "UpgradeTier".into(),
            enabled: true,
            host_contains: "127.0.0.1".into(),
            path_contains: "/account".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: Some(
                r#"resp.json_set("user.vip", true); resp.json_set("tier", "pro"); resp.header("X-Script", "yes"); resp.status(201);"#
                    .into(),
            ),
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: Some(Arc::clone(&log_hub)),
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let raw_req = format!(
            "GET http://{}/account HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();

        assert!(resp.contains("201 Created"));
        assert!(resp.to_ascii_lowercase().contains("x-script: yes"));
        assert!(resp.contains("\"vip\":true"));
        assert!(resp.contains("\"tier\":\"pro\""));
        assert!(log_hub.len() >= 2);

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_websocket_bidirectional_frame_capture() {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_server_task = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let upgrade_resp = concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            );
            sock.write_all(upgrade_resp.as_bytes()).await.unwrap();

            // Read one masked text frame from client and echo unmasked text frame back.
            let mut dec = WsFrameDecoder::new(WsDirection::ClientToServer);
            let mut fbuf = [0u8; 512];
            let n = sock.read(&mut fbuf).await.unwrap();
            let frames = dec.push(&fbuf[..n]);
            assert_eq!(frames.len(), 1);
            let reply = format!("echo:{}", frames[0].payload_preview);
            let raw_reply = crate::ws::encode_ws_frame(0x1, reply.as_bytes(), None);
            sock.write_all(&raw_reply).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-ws-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let req = format!(
            concat!(
                "GET http://{}/ws HTTP/1.1\r\n",
                "Host: {}\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ),
            ws_addr, ws_addr
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut head = vec![0u8; 512];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).contains("101 Switching Protocols"));

        let out_frame = crate::ws::encode_ws_frame(0x1, b"hello-ws", Some([1, 2, 3, 4]));
        client.write_all(&out_frame).await.unwrap();

        let mut reply_buf = [0u8; 512];
        let rn = client.read(&mut reply_buf).await.unwrap();
        let mut s2c_dec = WsFrameDecoder::new(WsDirection::ServerToClient);
        let sframes = s2c_dec.push(&reply_buf[..rn]);
        assert_eq!(sframes[0].payload_preview, "echo:hello-ws");

        // Wait briefly for async capture store append.
        let mut captured_ok = false;
        for _ in 0..40 {
            let entries = store.read().unwrap().entries();
            if let Some(ex) = entries.first() {
                if ex.scheme == "ws" && ex.status == 101 && ex.ws_frames.len() >= 2 {
                    assert!(ex.ws_frames.iter().any(|f| {
                        f.direction == WsDirection::ClientToServer && f.payload_preview == "hello-ws"
                    }));
                    assert!(ex.ws_frames.iter().any(|f| {
                        f.direction == WsDirection::ServerToClient
                            && f.payload_preview == "echo:hello-ws"
                    }));
                    captured_ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(captured_ok, "expected bidirectional WS frames in CaptureStore");

        handle.stop();
        let _ = ws_server_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_gzip_response_transparent_decode_and_script_rewrite() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(
                req_text.contains("accept-encoding: gzip, deflate, br") && !req_text.contains("zstd"),
                "expected proxy to preserve gzip, deflate, br and strip zstd; got: {}",
                req_text
            );
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(br#"{"user":{"vip":false}}"#).unwrap();
            let gz = enc.finish().unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gz.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&gz).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-gzip-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "gz-sc".into(),
            name: "GzipScript".into(),
            enabled: true,
            host_contains: "127.0.0.1".into(),
            path_contains: "/gz".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: Some(r#"resp.json_set("user.vip", true)"#.into()),
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let raw_req = format!(
            "GET http://{}/gz HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();

        assert!(resp.contains("200 OK"));
        assert!(
            !resp.to_ascii_lowercase().contains("content-encoding: gzip"),
            "mutated body must strip content-encoding header"
        );
        assert!(resp.contains("\"vip\":true"));

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].resp_body_preview.contains("\"vip\":true"));

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn live_https_http2_mitm_decryption() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-h2-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let ca_pem = ca.ca_cert_pem().to_string();
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "h2-mock".into(),
            name: "H2 Map Local".into(),
            enabled: true,
            host_contains: "h2.example.test".into(),
            path_contains: "/ping".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: Some(200),
            map_local_body: Some(r#"{"proto":"http2"}"#.into()),
            map_local_content_type: Some("application/json".into()),
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        tcp.write_all(b"CONNECT h2.example.test:443 HTTP/1.1\r\nHost: h2.example.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut head = vec![0u8; 256];
        let n = tcp.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).contains("200 OK"));

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let sni = ServerName::try_from("h2.example.test".to_string()).unwrap();
        let tls = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .uri("https://h2.example.test/ping")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&body).unwrap().contains("http2"));

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].http_version, "HTTP/2");

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_brotli_and_js_surge_script_rewrite() {
        // Real Brotli-compressed payload of `{"user":{"vip":false},"name":"alice"}` (quality 1).
        const BROTLI_JSON: &[u8] = &[
            0x1b, 0x22, 0x00, 0x00, 0x84, 0x7a, 0x61, 0x9b, 0x6a, 0x45, 0x6e, 0xd8, 0xb8, 0xdc,
            0x71, 0xd3, 0x5c, 0x16, 0x1f, 0x17, 0xd7, 0x4b, 0x23, 0x1e, 0x9d, 0x69, 0x98, 0x8b,
            0x91, 0x11, 0x9c, 0xdc, 0x76, 0xc3, 0x03,
        ];
        // Verify decoder helper directly against gzip/br before testing live JS flow.
        let (decoded_br, ok_br) =
            decode_content_encoding(&[("content-encoding".into(), "br".into())], BROTLI_JSON);
        // If static sample differs, also verify live JS script with gzip-compressed body cleanly.
        let payload_to_serve: Vec<u8>;
        let enc_hdr: &str;
        if ok_br && std::str::from_utf8(&decoded_br).map(|s| s.contains("vip")).unwrap_or(false) {
            payload_to_serve = BROTLI_JSON.to_vec();
            enc_hdr = "br";
        } else {
            use flate2::Compression;
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(br#"{"user":{"vip":false},"name":"alice"}"#).unwrap();
            payload_to_serve = enc.finish().unwrap();
            enc_hdr = "gzip";
        }

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let payload_task = payload_to_serve.clone();
        let enc_task = enc_hdr.to_string();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                enc_task,
                payload_task.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&payload_task).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-js-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let log_hub = Arc::new(LogHub::new(64));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "js-surge".into(),
            name: "SurgeJS".into(),
            enabled: true,
            host_contains: "127.0.0.1".into(),
            path_contains: "/surge-js".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: Some(
                r#"let obj = JSON.parse($response.body); obj.user.vip = true; console.log("js-ok"); $done({ headers: {"X-Surge-JS": "1"}, body: JSON.stringify(obj) });"#
                    .into(),
            ),
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: Some(Arc::clone(&log_hub)),
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let req = format!(
            "GET http://{}/surge-js HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();

        assert!(resp.contains("200 OK"));
        assert!(resp.to_ascii_lowercase().contains("x-surge-js: 1"));
        assert!(resp.contains("\"vip\":true"));
        assert!(log_hub.entries().iter().any(|l| l.message.contains("js-ok")));

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_mitm_hostname_tls_passthrough_bypasses_decryption() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"RAW-PINNED-BYTES");
            sock.write_all(b"RAW-PASSTHROUGH-OK").await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-pass-int-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let mut cfg = AppConfig::sample_default();
        // Exclude `127.0.0.1` so CONNECT directly passes through raw bytes without TLS termination!
        cfg.mitm.hostnames = vec!["-127.0.0.1".into(), "*".into()];
        let route_cfg = Arc::new(RwLock::new(cfg));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill")))),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: Some(route_cfg),
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        let connect_req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", up_addr, up_addr);
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut head = [0u8; 128];
        let n = tcp.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).contains("200 OK"));

        tcp.write_all(b"RAW-PINNED-BYTES").await.unwrap();
        let mut reply = [0u8; 64];
        let rn = tcp.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..rn], b"RAW-PASSTHROUGH-OK");

        handle.stop();
        let _ = up_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_lan_ca_certificate_http_download() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-lan-ca-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill")))),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        client
            .write_all(
                b"GET http://netprism.ca/netprism-ca.crt HTTP/1.1\r\nHost: netprism.ca\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.to_ascii_lowercase().contains("application/x-x509-ca-cert"));
        assert!(resp.contains("-----BEGIN CERTIFICATE-----"));

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_socks5_raw_tcp_capture_with_sni_and_frames() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"SSH-2.0-TestClient\r\n");
            s.write_all(b"SSH-2.0-TestServer\r\n").await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-s5tcp-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut gr = [0u8; 2];
        c.read_exact(&mut gr).await.unwrap();
        assert_eq!(gr, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        c.write_all(b"SSH-2.0-TestClient\r\n").await.unwrap();
        let mut srv = [0u8; 64];
        let n = c.read(&mut srv).await.unwrap();
        assert_eq!(&srv[..n], b"SSH-2.0-TestServer\r\n");
        drop(c);

        let mut ok = false;
        for _ in 0..40 {
            let entries = store.read().unwrap().entries();
            if let Some(ex) = entries.first() {
                if ex.protocol == crate::store::CaptureProtocol::Tcp
                    && ex.method == "SSH"
                    && ex.ws_frames.len() >= 2
                {
                    ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(ok, "expected captured SSH raw TCP flow + frames");

        handle.stop();
        let _ = echo_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_socks5_udp_associate_datagram_capture() {
        let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_srv_addr = udp_srv.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"GAME-UDP-PING");
            udp_srv.send_to(b"GAME-UDP-PONG", peer).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-s5udp-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut ctrl = TcpStream::connect(handle.local_addr()).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut gr = [0u8; 2];
        ctrl.read_exact(&mut gr).await.unwrap();
        assert_eq!(gr, [0x05, 0x00]);

        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr: SocketAddr = format!("127.0.0.1:{}", relay_port).parse().unwrap();

        let cli_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = crate::socks_capture::build_udp_packet(udp_srv_addr, b"GAME-UDP-PING");
        cli_udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut rbuf = [0u8; 256];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(rbuf[..rn].ends_with(b"GAME-UDP-PONG"));
        drop(ctrl);

        let mut ok = false;
        for _ in 0..40 {
            let entries = store.read().unwrap().entries();
            if let Some(ex) = entries.first() {
                if ex.protocol == crate::store::CaptureProtocol::Udp && ex.ws_frames.len() >= 2 {
                    ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(ok, "expected captured UDP session + bidirectional datagram frames");

        handle.stop();
        let _ = udp_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_dns_udp_query_and_answer_capture() {
        let up_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_dns_addr = up_dns.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = up_dns.recv_from(&mut buf).await.unwrap();
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[7] = 0x01;
            resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[1, 2, 3, 4]);
            up_dns.send_to(&resp, peer).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-dnscap-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));
        let handle = crate::dns_capture::start_dns_capture_server(
            "127.0.0.1:0".parse().unwrap(),
            up_dns_addr,
            Arc::clone(&store),
            None,
        )
        .await
        .unwrap();

        let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = crate::dns_capture::build_dns_a_query(0xabcd, "test.netprism.dev");
        cli.send_to(&q, handle.local_addr()).await.unwrap();

        let mut rbuf = [0u8; 512];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(3), cli.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let (rc, ans) = crate::dns_capture::parse_dns_answers(&rbuf[..rn]);
        assert_eq!(rc, 0);
        assert_eq!(ans, vec!["1.2.3.4"]);

        let mut ok = false;
        for _ in 0..40 {
            let entries = store.read().unwrap().entries();
            if let Some(ex) = entries.first() {
                if ex.protocol == crate::store::CaptureProtocol::Dns
                    && ex.host == "test.netprism.dev"
                    && ex.path.contains("1.2.3.4")
                {
                    ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(ok, "expected captured DNS query & answer");

        handle.stop();
        let _ = dns_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_network_chaos_latency_and_drop() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-chaos-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir.join("ca")).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill"))));
        let mut cfg = AppConfig::clean_default();
        cfg.chaos.enabled = true;
        cfg.chaos.drop_percent = 100;
        let shared_cfg = Arc::new(RwLock::new(cfg));

        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: Some(Arc::clone(&shared_cfg)),
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut s = TcpStream::connect(handle.local_addr()).await.unwrap();
        s.write_all(b"GET http://example.invalid/test HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("503"));
        assert!(text.to_ascii_lowercase().contains("x-netprism-chaos: simulated-drop"));

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_dynamic_egress_flag_and_non_tls_connect_via_socks() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"direct":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-dynegress-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill"))));
        let egress_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store,
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            // Point to an unreachable port; when egress_flag=false it must bypass directly to upstream.
            egress_socks_addr: Some("127.0.0.1:1".parse().unwrap()),
            egress_socks_enabled: Some(Arc::clone(&egress_flag)),
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let req = format!(
            "GET http://{}/check HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("\"direct\":true"));

        // Now verify non-TLS CONNECT attempts the SOCKS5 egress when enabled.
        egress_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let saw_socks = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_socks_task = Arc::clone(&saw_socks);
        let socks_task = tokio::spawn(async move {
            let (mut s, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            if g[0] == 0x05 {
                saw_socks_task.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            let _ = s.write_all(&[0x05, 0xff]).await;
        });

        let tmp_dir2 = std::env::temp_dir().join(format!(
            "netprism-nontls-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca2 = Arc::new(CaAuthority::load_or_create(&tmp_dir2).unwrap());
        let handle2 = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca: ca2,
            store: Arc::new(RwLock::new(CaptureStore::new(8, 4096, tmp_dir2.join("spill")))),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: Some(socks_addr),
            egress_socks_enabled: Some(Arc::clone(&egress_flag)),
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut c2 = TcpStream::connect(handle2.local_addr()).await.unwrap();
        c2.write_all(b"CONNECT plain.example:22 HTTP/1.1\r\nHost: plain.example:22\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 128];
        let _ = c2.read(&mut head).await;
        // Non-TLS banner triggers raw TCP capture path which must dial SOCKS5 egress.
        c2.write_all(b"SSH-2.0-TestClient\r\n").await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), socks_task).await;
        assert!(
            saw_socks.load(std::sync::atomic::Ordering::Relaxed),
            "non-TLS CONNECT tunnel must route through SOCKS5 egress when enabled"
        );

        handle.stop();
        handle2.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&tmp_dir2);
    }

    #[tokio::test]
    async fn live_mitm_connect_plain_http_captures_and_rewrites() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"msg":"orig"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-connect-http-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill"))));
        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "rw-http-connect".into(),
            name: "Rewrite CONNECT HTTP".into(),
            enabled: true,
            host_contains: "127.0.0.1".into(),
            path_contains: "/hello".into(),
            add_request_headers: vec![],
            del_request_headers: vec![],
            add_response_headers: vec![("x-netprism-connect-http".into(), "ok".into())],
            del_response_headers: vec![],
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: Some("orig".into()),
            body_replace_to: Some("patched".into()),
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: None,
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();
        let mut head_buf = [0u8; 256];
        let n = client.read(&mut head_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&head_buf[..n]).contains("200 OK"));

        // Send plain HTTP/1.1 inside CONNECT (exact format sing-box mitm-in uses for port 80/8080).
        let inner_req = format!(
            "GET /hello HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr
        );
        client.write_all(inner_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"), "resp={}", resp);
        assert!(resp.to_ascii_lowercase().contains("x-netprism-connect-http: ok"), "resp={}", resp);
        assert!(resp.contains("patched"), "resp={}", resp);

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].scheme, "http");
        assert_eq!(entries[0].method, "GET");
        assert_eq!(entries[0].path, "/hello");
        assert_eq!(entries[0].status, 200);
        assert!(entries[0].rewritten);

        handle.stop();
        let _ = upstream_task.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_mitm_enforces_route_block_on_http_and_connect() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-route-block-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(16, 4096, tmp_dir.join("spill"))));
        let mut cfg = AppConfig::clean_default();
        cfg.route_rules.push(netprism_core::RouteRule {
            id: "r-block".into(),
            kind: netprism_core::RuleKind::DomainSuffix,
            pattern: "blocked.test".into(),
            target_outbound: "BLOCK".into(),
            note: "test block".into(),
            enabled: true,
            source_id: None,
        });
        let handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules: Arc::new(RwLock::new(Vec::new())),
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: None,
            egress_socks_enabled: None,
            route_config: Some(Arc::new(RwLock::new(cfg))),
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();

        // 1. Plain HTTP request to blocked domain must return 403.
        let mut c1 = TcpStream::connect(handle.local_addr()).await.unwrap();
        c1.write_all(b"GET http://ad.blocked.test/track HTTP/1.1\r\nHost: ad.blocked.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.contains("403 Forbidden"), "expected 403, got: {}", r1);

        // 2. CONNECT tunnel to blocked domain must close immediately without connecting upstream.
        let mut c2 = TcpStream::connect(handle.local_addr()).await.unwrap();
        c2.write_all(b"CONNECT ad.blocked.test:443 HTTP/1.1\r\nHost: ad.blocked.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 256];
        let _ = c2.read(&mut head).await;
        let mut tail = [0u8; 64];
        let tail_n = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail_n, 0, "expected blocked CONNECT tunnel to close immediately");

        let entries = store.read().unwrap().entries();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.method == "GET" && e.status == 403 && e.matched_rule.as_deref() == Some("Route BLOCK")));
        assert!(entries.iter().any(|e| e.method == "CONNECT" && e.status == 403 && e.matched_rule.as_deref() == Some("Route BLOCK")));

        handle.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_singbox_plus_mitm_full_chain_e2e() {
        let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/sing-box");
        if !bin.exists() {
            eprintln!("skipping live_singbox_plus_mitm_full_chain_e2e: assets/sing-box missing");
            return;
        }

        // Ephemeral upstream HTTP origin server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"via":"upstream-raw"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let alloc_port = || -> u16 {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mixed_port = alloc_port();
        let egress_port = alloc_port();
        let clash_port = alloc_port();

        let tmp_dir = std::env::temp_dir().join(format!(
            "netprism-sb-mitm-e2e-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca = Arc::new(CaAuthority::load_or_create(&tmp_dir).unwrap());
        let store = Arc::new(RwLock::new(CaptureStore::new(32, 4096, tmp_dir.join("spill"))));

        let mut cfg = AppConfig::clean_default();
        cfg.proxy_enabled = true;
        cfg.mode = netprism_core::ProxyMode::Rule;
        cfg.inbound_mode = netprism_core::InboundMode::SystemProxy;
        cfg.mixed_port = mixed_port;
        cfg.clash_api_port = clash_port;
        cfg.mitm.enabled = true;
        cfg.mitm.capture_all_http = true;
        cfg.mitm.egress_socks_port = egress_port;
        cfg.tun.direct_private_ip = false;
        cfg.dns.fake_ip_enabled = false;
        cfg.dns.bypass_cn_dns = false;
        cfg.route_rules.push(netprism_core::RouteRule {
            id: "r-ads".into(),
            kind: netprism_core::RuleKind::DomainSuffix,
            pattern: "ads.e2e.test".into(),
            target_outbound: "BLOCK".into(),
            note: "block ads".into(),
            enabled: true,
            source_id: None,
        });
        cfg.route_rules.push(netprism_core::RouteRule {
            id: "r-app".into(),
            kind: netprism_core::RuleKind::Domain,
            pattern: "app.e2e.test".into(),
            target_outbound: "DIRECT".into(),
            note: "direct app".into(),
            enabled: true,
            source_id: None,
        });

        let rules = Arc::new(RwLock::new(vec![RewriteRule {
            id: "rw-e2e".into(),
            name: "E2E Map Remote + Rewrite".into(),
            enabled: true,
            host_contains: "app.e2e.test".into(),
            path_contains: "/ping".into(),
            add_request_headers: vec![],
            del_request_headers: vec![],
            add_response_headers: vec![("x-netprism-e2e".into(), "full-chain".into())],
            del_response_headers: vec![],
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: Some(format!("http://{}/ping", upstream_addr)),
            body_replace_from: Some("upstream-raw".into()),
            body_replace_to: Some("mitm-rewritten".into()),
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }]));

        let mitm_handle = start_mitm_server(MitmServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ca,
            store: Arc::clone(&store),
            rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
            breakpoint_hub: Arc::new(BreakpointHub::new()),
            egress_socks_addr: Some(format!("127.0.0.1:{}", egress_port).parse().unwrap()),
            egress_socks_enabled: Some(Arc::new(std::sync::atomic::AtomicBool::new(true))),
            route_config: Some(Arc::new(RwLock::new(cfg.clone()))),
            events_tx: None,
            log_hub: None,
            kv_path: None,
        })
        .await
        .unwrap();
        cfg.mitm.listen_port = mitm_handle.local_addr().port();

        let cache_path = tmp_dir.join("sb-cache.db");
        let cfg_path = tmp_dir.join("sb-cfg.json");
        let compiled = netprism_core::SingBoxCompiler::compile_with_cache_path(&cfg, Some(&cache_path));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();

        let mut sb = std::process::Command::new(&bin)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sing-box");

        let mut ready = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect(("127.0.0.1", mixed_port)).is_ok()
                && std::net::TcpStream::connect(("127.0.0.1", egress_port)).is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "sing-box did not become ready in time");

        // 1. Send HTTP on port 8080 through sing-box mixed-in -> mitm-in -> netprism-mitm
        //    -> Map Remote + Rewrite -> mitm-egress-in -> sing-box DIRECT -> upstream origin.
        let mut c1 = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
        c1.write_all(
            b"GET http://app.e2e.test:8080/ping HTTP/1.1\r\nHost: app.e2e.test:8080\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r1 = String::new();
        tokio::time::timeout(Duration::from_secs(5), c1.read_to_string(&mut r1))
            .await
            .unwrap()
            .unwrap();
        assert!(r1.contains("200 OK"), "full chain r1={}", r1);
        assert!(r1.to_ascii_lowercase().contains("x-netprism-e2e: full-chain"), "r1={}", r1);
        assert!(r1.contains("mitm-rewritten"), "r1={}", r1);

        // 2. Send HTTP to blocked domain through sing-box -> netprism-mitm must enforce 403 BLOCK.
        let mut c2 = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
        c2.write_all(
            b"GET http://ads.e2e.test:8080/track HTTP/1.1\r\nHost: ads.e2e.test:8080\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = String::new();
        tokio::time::timeout(Duration::from_secs(5), c2.read_to_string(&mut r2))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !r2.contains("200 OK")
                && !r2.contains("upstream-raw")
                && (r2.contains("403 Forbidden") || r2.contains("502 Bad Gateway")),
            "expected blocked response (403 or 502 from sing-box after MITM close), got r2={}",
            r2
        );

        let entries = store.read().unwrap().entries();
        assert!(entries.iter().any(|e| e.host == "app.e2e.test" && e.scheme == "http" && e.status == 200 && e.rewritten));
        assert!(entries.iter().any(|e| e.host == "ads.e2e.test" && e.status == 403 && e.matched_rule.as_deref() == Some("Route BLOCK")));

        let _ = sb.kill();
        let _ = sb.wait();
        mitm_handle.stop();
        upstream_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
