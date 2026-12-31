use crate::ipc::{DaemonRequest, DaemonResponse, default_ipc_endpoint};
use anyhow::{Context, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub struct DaemonClient;

impl DaemonClient {
    pub fn is_available() -> bool {
        #[cfg(unix)]
        {
            let endpoint = default_ipc_endpoint();
            if !std::path::Path::new(&endpoint).exists() {
                return false;
            }
            // Verify a process is actually listening instead of trusting a stale socket file.
            std::os::unix::net::UnixStream::connect(&endpoint).is_ok()
        }
        #[cfg(windows)]
        {
            tokio::net::windows::named_pipe::ClientOptions::new()
                .open(default_ipc_endpoint())
                .is_ok()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    pub async fn send(req: &DaemonRequest) -> Result<DaemonResponse> {
        let endpoint = default_ipc_endpoint();
        tokio::time::timeout(Duration::from_secs(5), async {
            #[cfg(unix)]
            let stream = {
                use tokio::net::UnixStream;
                UnixStream::connect(&endpoint)
                    .await
                    .with_context(|| format!("无法连接 netprism-daemon ({})", endpoint))?
            };

            #[cfg(windows)]
            let stream = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(&endpoint)
                .with_context(|| format!("无法连接 Windows Named Pipe ({})", endpoint))?;

            #[cfg(any(unix, windows))]
            {
                let (reader, mut writer) = tokio::io::split(stream);
                let mut payload = serde_json::to_string(req)?;
                payload.push('\n');
                writer.write_all(payload.as_bytes()).await?;

                let mut lines = BufReader::new(reader).lines();
                let line = lines
                    .next_line()
                    .await?
                    .context("netprism-daemon 未返回响应")?;
                let resp: DaemonResponse = serde_json::from_str(&line)?;
                Ok(resp)
            }

            #[cfg(not(any(unix, windows)))]
            {
                let _ = (req, endpoint);
                anyhow::bail!("当前平台暂通过内置监督器管理 sing-box")
            }
        })
        .await
        .context("与 netprism-daemon 通信超时 (5s)")?
    }
}
