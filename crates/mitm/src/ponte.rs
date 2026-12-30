use crate::logs::{LogHub, LogLevel};
use anyhow::{Context, Result};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::debug;

pub struct PonteConfig {
    pub bind_addr: SocketAddr,
    pub token: String,
    pub log_hub: Option<Arc<LogHub>>,
}

pub struct PonteHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl PonteHandle {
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

/// Token-authenticated remote proxy & LAN tunnel server (Surge Ponte parity).
pub async fn start_ponte_server(cfg: PonteConfig) -> Result<PonteHandle> {
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .with_context(|| format!("failed to bind Ponte server on {}", cfg.bind_addr))?;
    let addr = listener.local_addr()?;
    let token = Arc::new(cfg.token);
    let log_hub = cfg.log_hub;

    if let Some(h) = &log_hub {
        h.push("Ponte", LogLevel::Info, format!("Ponte 远程穿透服务启动于 {}", addr));
    }

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        continue;
                    };
                    let tok = Arc::clone(&token);
                    let hub = log_hub.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            let t = Arc::clone(&tok);
                            let h = hub.clone();
                            async move { handle_ponte_request(req, peer, &t, h).await }
                        });
                        if let Err(e) = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await
                        {
                            debug!("Ponte conn closed: {}", e);
                        }
                    });
                }
            }
        }
    });

    Ok(PonteHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_ponte_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    expected_token: &str,
    log_hub: Option<Arc<LogHub>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if !is_authorized(&req, expected_token) {
        if let Some(h) = &log_hub {
            h.push("Ponte", LogLevel::Warn, format!("拒绝未授权访问: {}", peer));
        }
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                r#"{"error":"unauthorized","hint":"provide X-NetPrism-Ponte-Token or Proxy-Authorization: Bearer <token>"}"#,
            )))
            .unwrap());
    }

    if req.method() == Method::GET && req.uri().path() == "/ponte/health" {
        let devices = netprism_platform::list_lan_devices();
        let body = json!({
            "status": "ok",
            "service": "netprism-ponte",
            "lan_devices": devices
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }

    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_default();
        if let Some(h) = &log_hub {
            h.push(
                "Ponte",
                LogLevel::Info,
                format!("远程隧道 {} → {}", peer, authority),
            );
        }
        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            let Ok(mut upstream) = TcpStream::connect(authority.as_str()).await else {
                return;
            };
            let mut client = TokioIo::new(upgraded);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .body(Full::new(Bytes::from("Use CONNECT or GET /ponte/health")))
        .unwrap())
}

fn is_authorized(req: &Request<Incoming>, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    if let Some(v) = req
        .headers()
        .get("x-netprism-ponte-token")
        .and_then(|h| h.to_str().ok())
    {
        if v.trim() == expected {
            return true;
        }
    }
    if let Some(v) = req
        .headers()
        .get("proxy-authorization")
        .and_then(|h| h.to_str().ok())
    {
        if let Some(bearer) = v.trim().strip_prefix("Bearer ") {
            if bearer.trim() == expected {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn live_ponte_authenticated_remote_tunnel() {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut s, _) = up.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"PONTE-PING");
            s.write_all(b"PONTE-PONG").await.unwrap();
        });

        let handle = start_ponte_server(PonteConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            token: "secret-xyz".into(),
            log_hub: None,
        })
        .await
        .unwrap();
        let addr = handle.local_addr();

        // 1. Unauthorized must get 401.
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /ponte/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.contains("401 Unauthorized"));

        // 2. Authorized health check returns 200 JSON.
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(
            b"GET /ponte/health HTTP/1.1\r\nHost: localhost\r\nX-NetPrism-Ponte-Token: secret-xyz\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.contains("200 OK"));
        assert!(r2.contains("netprism-ponte"));

        // 3. Authenticated CONNECT tunnel relays bidirectionally.
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: Bearer secret-xyz\r\n\r\n",
            up_addr, up_addr
        );
        c3.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 128];
        let n = c3.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).contains("200 OK"));
        c3.write_all(b"PONTE-PING").await.unwrap();
        let mut pong = [0u8; 32];
        let pn = c3.read(&mut pong).await.unwrap();
        assert_eq!(&pong[..pn], b"PONTE-PONG");

        handle.stop();
        let _ = up_task.await;
    }
}
