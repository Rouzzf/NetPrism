use anyhow::Result;
use netprism_daemon::{
    DaemonRequest, DaemonResponse, SingBoxSupervisor, UtunSniffer, default_ipc_endpoint,
};
use netprism_platform::default_data_dir;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "netprism_daemon=info".into()),
        )
        .init();

    let endpoint = default_ipc_endpoint();
    let data_dir = default_data_dir();
    let supervisor = Arc::new(Mutex::new(SingBoxSupervisor::new(&data_dir)));
    let sniffer = Arc::new(Mutex::new(UtunSniffer::new()));

    info!("NetPrism daemon starting (endpoint={})", endpoint);

    #[cfg(unix)]
    {
        use tokio::net::UnixListener;

        let _ = std::fs::remove_file(&endpoint);
        let listener = UnixListener::bind(&endpoint)?;
        // Allow non-root desktop NetPrism.app to communicate with root LaunchDaemon.
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o666));
        }
        info!("Listening on Unix socket {}", endpoint);

        let mut sigterm_fut = std::pin::pin!(async {
            #[cfg(unix)]
            {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                {
                    sig.recv().await;
                    return;
                }
            }
            let _ = tokio::signal::ctrl_c().await;
        });

        loop {
            tokio::select! {
                _ = &mut sigterm_fut => {
                    info!("Shutdown signal received; stopping sing-box & sniffer");
                    sniffer.lock().await.stop().await;
                    supervisor.lock().await.stop().await;
                    let _ = std::fs::remove_file(&endpoint);
                    return Ok(());
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let sup = Arc::clone(&supervisor);
                            let snf = Arc::clone(&sniffer);
                            tokio::spawn(async move {
                                serve_ipc_stream(stream, sup, snf).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!("accept() error (continuing): {}", err);
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;

        info!("Listening on Windows Named Pipe {}", endpoint);
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&endpoint)?;

        loop {
            server.connect().await?;
            let connected = server;
            server = ServerOptions::new().create(&endpoint)?;
            let sup = Arc::clone(&supervisor);
            let snf = Arc::clone(&sniffer);
            tokio::spawn(async move {
                serve_ipc_stream(connected, sup, snf).await;
            });
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (supervisor, sniffer);
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

async fn serve_ipc_stream<S>(
    stream: S,
    supervisor: Arc<Mutex<SingBoxSupervisor>>,
    sniffer: Arc<Mutex<UtunSniffer>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let response = match serde_json::from_str::<DaemonRequest>(&line) {
            Ok(req) => handle_request(req, &supervisor, &sniffer).await,
            Err(err) => DaemonResponse::Error {
                message: format!("invalid IPC request: {}", err),
            },
        };
        if let Ok(mut out) = serde_json::to_string(&response) {
            out.push('\n');
            if writer.write_all(out.as_bytes()).await.is_err() {
                break;
            }
        }
    }
}

async fn handle_request(
    req: DaemonRequest,
    supervisor: &Arc<Mutex<SingBoxSupervisor>>,
    sniffer: &Arc<Mutex<UtunSniffer>>,
) -> DaemonResponse {
    match req {
        DaemonRequest::Status => {
            let mut sup = supervisor.lock().await;
            DaemonResponse::Status(sup.status())
        }
        DaemonRequest::Start { singbox_config } => {
            let mut sup = supervisor.lock().await;
            match sup.start(&singbox_config).await {
                Ok(()) => DaemonResponse::Ok {
                    message: "sing-box 已启动".into(),
                },
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::Reload { singbox_config } => {
            let mut sup = supervisor.lock().await;
            match sup.reload(&singbox_config).await {
                Ok(()) => DaemonResponse::Ok {
                    message: "sing-box 配置已重载".into(),
                },
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::Stop => {
            sniffer.lock().await.stop().await;
            let mut sup = supervisor.lock().await;
            sup.stop().await;
            DaemonResponse::Ok {
                message: "sing-box 已停止".into(),
            }
        }
        DaemonRequest::StartSniff { interface } => {
            let mut snf = sniffer.lock().await;
            match snf.start(&interface).await {
                Ok(active_iface) => DaemonResponse::Ok {
                    message: format!("utun 抓包已启动 ({})", active_iface),
                },
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::StopSniff => {
            let mut snf = sniffer.lock().await;
            snf.stop().await;
            DaemonResponse::Ok {
                message: "utun 抓包已停止".into(),
            }
        }
        DaemonRequest::PollPackets { after_id, limit } => {
            let snf = sniffer.lock().await;
            let (active, interface, packets) = snf.poll(after_id, limit);
            DaemonResponse::Packets {
                active,
                interface,
                packets,
            }
        }
    }
}
