use crate::ipc::RawCapturedPacket;
#[cfg(target_os = "macos")]
use crate::ipc::encode_hex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use tokio::process::Child;

const MAX_SNIFFER_PACKETS: usize = 2000;

pub struct UtunSniffer {
    active: Arc<AtomicBool>,
    interface: Arc<RwLock<String>>,
    buffer: Arc<RwLock<VecDeque<RawCapturedPacket>>>,
    #[cfg(target_os = "macos")]
    next_id: Arc<AtomicU64>,
    child: Option<Child>,
}

impl Default for UtunSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl UtunSniffer {
    pub fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            interface: Arc::new(RwLock::new(String::new())),
            buffer: Arc::new(RwLock::new(VecDeque::new())),
            #[cfg(target_os = "macos")]
            next_id: Arc::new(AtomicU64::new(1)),
            child: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn current_interface(&self) -> String {
        self.interface
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn poll(&self, after_id: u64, limit: usize) -> (bool, String, Vec<RawCapturedPacket>) {
        let active = self.is_active();
        let iface = self.current_interface();
        let cap = limit.clamp(1, 500);
        let packets = self
            .buffer
            .read()
            .map(|buf| {
                buf.iter()
                    .filter(|p| p.id > after_id)
                    .take(cap)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        (active, iface, packets)
    }

    pub async fn stop(&mut self) {
        self.active.store(false, Ordering::Relaxed);
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    #[cfg(target_os = "macos")]
    pub async fn start(&mut self, preferred_iface: &str) -> anyhow::Result<String> {
        use std::process::Stdio;
        use tokio::io::AsyncReadExt;

        self.stop().await;

        let pref = preferred_iface.to_string();
        let iface = tokio::task::spawn_blocking(move || detect_tun_interface(&pref))
            .await
            .unwrap_or_default();
        if iface.is_empty() {
            anyhow::bail!("未检测到活跃的 NetPrism utun 网卡 (172.19.0.1)");
        }
        let mut child = tokio::process::Command::new("/usr/sbin/tcpdump")
            .args(["-i", &iface, "-U", "-n", "-w", "-", "-s", "2048"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!("无法打开 tcpdump 输出管道");
        };

        if let Ok(mut g) = self.interface.write() {
            *g = iface.clone();
        }
        // Per-session flag so a dying previous reader task can never clear a new session's flag.
        let session_active = Arc::new(AtomicBool::new(true));
        self.active = Arc::clone(&session_active);
        self.child = Some(child);

        let active_flag = session_active;
        let buffer = Arc::clone(&self.buffer);
        let next_id = Arc::clone(&self.next_id);

        tokio::spawn(async move {
            let mut global_hdr = [0u8; 24];
            if stdout.read_exact(&mut global_hdr).await.is_err() {
                active_flag.store(false, Ordering::Relaxed);
                return;
            }
            let magic_le = u32::from_le_bytes([
                global_hdr[0],
                global_hdr[1],
                global_hdr[2],
                global_hdr[3],
            ]);
            let big_endian = magic_le == 0xd4c3b2a1;
            let read_u32 = |slice: &[u8]| -> u32 {
                let arr: [u8; 4] = slice.try_into().unwrap_or([0; 4]);
                if big_endian {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                }
            };
            let link_type = read_u32(&global_hdr[20..24]);

            let mut pkt_hdr = [0u8; 16];
            while active_flag.load(Ordering::Relaxed) {
                if stdout.read_exact(&mut pkt_hdr).await.is_err() {
                    break;
                }
                let ts_sec = read_u32(&pkt_hdr[0..4]) as i64;
                let ts_usec = read_u32(&pkt_hdr[4..8]) as i64;
                let incl_len = read_u32(&pkt_hdr[8..12]) as usize;
                if incl_len == 0 || incl_len > 65535 {
                    break;
                }
                let mut data = vec![0u8; incl_len];
                if stdout.read_exact(&mut data).await.is_err() {
                    break;
                }
                let kept = &data[..data.len().min(2048)];
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                let rec = RawCapturedPacket {
                    id,
                    timestamp_ms: ts_sec * 1000 + ts_usec / 1000,
                    link_type,
                    raw_hex: encode_hex(kept),
                };
                if let Ok(mut buf) = buffer.write() {
                    buf.push_back(rec);
                    while buf.len() > MAX_SNIFFER_PACKETS {
                        buf.pop_front();
                    }
                }
            }
            active_flag.store(false, Ordering::Relaxed);
        });

        Ok(iface)
    }

    #[cfg(not(target_os = "macos"))]
    pub async fn start(&mut self, preferred_iface: &str) -> anyhow::Result<String> {
        let _ = (preferred_iface, MAX_SNIFFER_PACKETS);
        anyhow::bail!("当前平台暂使用代理流抓包引擎（TUN 原始抓包仅在 macOS root 守护进程下启用）")
    }
}

#[cfg(target_os = "macos")]
pub fn detect_tun_interface(preferred: &str) -> String {
    if let Ok(out) = std::process::Command::new("/sbin/ifconfig").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut current = String::new();
        for line in text.lines() {
            if !line.starts_with('\t') && !line.starts_with(' ') {
                if let Some((name, _)) = line.split_once(':') {
                    current = name.trim().to_string();
                }
            } else if current.starts_with("utun") && line.contains("172.19.0.1") {
                return current;
            }
        }
        if !preferred.is_empty() && text.contains(&format!("{}:", preferred)) {
            return preferred.to_string();
        }
    }
    preferred.to_string()
}
