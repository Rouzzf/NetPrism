use crate::ipc::DaemonStatus;
use anyhow::{Context, Result, bail};
use netprism_platform::locate_sing_box;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

pub struct SingBoxSupervisor {
    singbox_path: Option<PathBuf>,
    config_path: PathBuf,
    child: Option<Child>,
    last_error: Option<String>,
    recent_errors: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    log_tx: Option<mpsc::UnboundedSender<(String, String)>>,
}

impl SingBoxSupervisor {
    pub fn new(work_dir: &Path) -> Self {
        Self {
            singbox_path: locate_sing_box(),
            config_path: work_dir.join("sing-box.generated.json"),
            child: None,
            last_error: None,
            recent_errors: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            log_tx: None,
        }
    }

    /// Sets an optional sink receiving `(stream_name, log_line)` from `sing-box`.
    pub fn set_log_sender(&mut self, tx: mpsc::UnboundedSender<(String, String)>) {
        self.log_tx = Some(tx);
    }

    pub fn write_config(&self, config: &Value) -> Result<PathBuf> {
        let mut effective = config.clone();
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent)?;
            // Isolate cache_file inside this supervisor's work_dir so a root
            // LaunchDaemon never leaves a root-owned cache DB in the user's data dir.
            if let Some(cache_obj) = effective
                .get_mut("experimental")
                .and_then(|e| e.get_mut("cache_file"))
                .and_then(|c| c.as_object_mut())
            {
                let isolated_cache = parent.join("sing-box-cache.db");
                cache_obj.insert(
                    "path".into(),
                    serde_json::json!(isolated_cache.to_string_lossy().to_string()),
                );
            }
        }
        let pretty = serde_json::to_string_pretty(&effective)?;
        let tmp_path = self.config_path.with_extension("json.tmp");
        std::fs::write(&tmp_path, pretty)
            .with_context(|| format!("failed to write {}", tmp_path.display()))?;
        std::fs::rename(&tmp_path, &self.config_path).with_context(|| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("failed to replace {}", self.config_path.display())
        })?;
        Ok(self.config_path.clone())
    }

    pub async fn start(&mut self, config: &Value) -> Result<()> {
        self.stop().await;
        let cfg_path = self.write_config(config)?;
        let Some(bin) = self.singbox_path.clone().or_else(locate_sing_box) else {
            let msg = "未找到 sing-box 内核二进制（可通过 brew install sing-box 或设置 NETPRISM_SINGBOX_PATH 指定）".to_string();
            self.last_error = Some(msg.clone());
            bail!("{}", msg);
        };
        self.singbox_path = Some(bin.clone());

        match Command::new(&bin)
            .arg("run")
            .arg("-c")
            .arg(&cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(mut child) => {
                let startup_errs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
                self.recent_errors = std::sync::Arc::clone(&startup_errs);
                if let Some(stdout) = child.stdout.take() {
                    let tx_out = self.log_tx.clone();
                    tokio::spawn(async move {
                        let mut lines = BufReader::new(stdout).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            if let Some(tx) = &tx_out {
                                if tx.send(("stdout".into(), line)).is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
                if let Some(stderr) = child.stderr.take() {
                    let tx_err = self.log_tx.clone();
                    let err_buf = std::sync::Arc::clone(&startup_errs);
                    tokio::spawn(async move {
                        let mut lines = BufReader::new(stderr).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let clean = strip_ansi_simple(&line);
                            if let Ok(mut g) = err_buf.lock() {
                                if g.len() >= 20 {
                                    g.remove(0);
                                }
                                g.push(clean.clone());
                            }
                            if let Some(tx) = &tx_err {
                                let _ = tx.send(("stderr".into(), clean));
                            }
                        }
                    });
                }

                // Detect fast sing-box startup failure (up to 600ms, polled every 100ms).
                let mut exit_opt = None;
                for _ in 0..6 {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    if let Ok(Some(st)) = child.try_wait() {
                        exit_opt = Some(st);
                        break;
                    }
                }
                if let Some(exit_status) = exit_opt {
                    let captured = startup_errs
                        .lock()
                        .map(|g| g.join(" | "))
                        .unwrap_or_default();
                    let lower = captured.to_ascii_lowercase();
                    let msg = if lower.contains("operation not permitted")
                        || lower.contains("permission denied")
                    {
                        "TUN 虚拟网卡需要管理员权限：请在「DNS 与系统」一键安装 Helper，或先切换为「系统代理」模式".to_string()
                    } else if !captured.is_empty() {
                        format!("sing-box 启动后退出 ({}): {}", exit_status, captured)
                    } else {
                        format!("sing-box 启动后立即退出 ({})", exit_status)
                    };
                    self.last_error = Some(msg.clone());
                    bail!("{}", msg);
                }

                self.child = Some(child);
                self.last_error = None;
                Ok(())
            }
            Err(err) => {
                let msg = format!("启动 sing-box 失败: {}", err);
                self.last_error = Some(msg.clone());
                bail!("{}", msg);
            }
        }
    }

    pub async fn reload(&mut self, config: &Value) -> Result<()> {
        self.start(config).await
    }

    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    pub fn status(&mut self) -> DaemonStatus {
        let mut running = false;
        let mut pid = None;
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    running = true;
                    pid = child.id();
                }
                Ok(Some(st)) => {
                    let tail = self
                        .recent_errors
                        .lock()
                        .map(|g| {
                            g.iter()
                                .rev()
                                .take(3)
                                .rev()
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(" | ")
                        })
                        .unwrap_or_default();
                    if !tail.is_empty() {
                        self.last_error = Some(format!("sing-box 意外退出 ({}): {}", st, tail));
                    } else if self.last_error.is_none() {
                        self.last_error = Some(format!("sing-box 意外退出 ({})", st));
                    }
                    self.child = None;
                }
                Err(e) => {
                    self.last_error = Some(format!("检查 sing-box 状态失败: {}", e));
                    self.child = None;
                }
            }
        }

        DaemonStatus {
            running,
            pid,
            singbox_path: self
                .singbox_path
                .as_ref()
                .map(|p| p.display().to_string()),
            config_path: Some(self.config_path.display().to_string()),
            last_error: self.last_error.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netprism_core::{AppConfig, SingBoxCompiler};

    #[test]
    fn writes_compiled_singbox_config() {
        let dir = std::env::temp_dir().join(format!("netprism-daemon-test-{}", std::process::id()));
        let supervisor = SingBoxSupervisor::new(&dir);
        let cfg = SingBoxCompiler::compile(&AppConfig::sample_default());
        let written = supervisor.write_config(&cfg).unwrap();
        assert!(written.exists());
        let raw = std::fs::read_to_string(&written).unwrap();
        assert!(raw.contains("mitm-egress-in"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rewrites_cache_file_path_into_supervisor_workdir() {
        let dir = std::env::temp_dir().join(format!("netprism-daemon-cache-{}", std::process::id()));
        let user_cache = std::env::temp_dir().join("user-owned-dir/sing-box-cache.db");
        let supervisor = SingBoxSupervisor::new(&dir);
        let cfg = SingBoxCompiler::compile_with_cache_path(
            &AppConfig::sample_default(),
            Some(&user_cache),
        );
        let written = supervisor.write_config(&cfg).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&written).unwrap()).unwrap();
        let expected = dir.join("sing-box-cache.db").to_string_lossy().to_string();
        assert_eq!(
            parsed["experimental"]["cache_file"]["path"].as_str(),
            Some(expected.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn strip_ansi_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}
