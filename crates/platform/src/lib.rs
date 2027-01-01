use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningApp {
    pub pid: u32,
    pub name: String,
    pub display_name: String,
    pub exe_path: String,
    pub app_bundle_or_dir: String,
    pub memory_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub path: String,
}

/// Lists active user-visible processes grouped by macOS `.app` bundle or Windows install dir.
pub fn list_running_apps() -> Vec<RunningApp> {
    let mut sys = System::new_with_specifics(
        RefreshKind::new().with_processes(
            ProcessRefreshKind::new()
                .with_exe(UpdateKind::Always)
                .with_memory(),
        ),
    );
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let mut grouped: HashMap<String, RunningApp> = HashMap::new();

    for (pid, proc_info) in sys.processes() {
        let exe_path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        if exe_path.is_empty() {
            continue;
        }

        let raw_name = proc_info.name().to_string_lossy().to_string();
        let (group_key, display_name, bundle_or_dir) = classify_app(&raw_name, &exe_path);
        let mem_mb = proc_info.memory() / (1024 * 1024);

        grouped
            .entry(group_key)
            .and_modify(|existing| {
                existing.memory_mb += mem_mb;
            })
            .or_insert_with(|| RunningApp {
                pid: pid.as_u32(),
                name: raw_name,
                display_name,
                exe_path,
                app_bundle_or_dir: bundle_or_dir,
                memory_mb: mem_mb,
            });
    }

    let mut apps: Vec<RunningApp> = grouped.into_values().collect();
    apps.sort_by(|a, b| {
        b.memory_mb
            .cmp(&a.memory_mb)
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    apps
}

fn classify_app(raw_name: &str, exe_path: &str) -> (String, String, String) {
    #[cfg(target_os = "macos")]
    {
        if let Some(idx) = exe_path.find(".app/") {
            let bundle = &exe_path[..idx + 4];
            let display = Path::new(bundle)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| raw_name.to_string());
            return (bundle.to_string(), display, bundle.to_string());
        }
        let parent = Path::new(exe_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| exe_path.to_string());
        (exe_path.to_string(), raw_name.to_string(), parent)
    }

    #[cfg(target_os = "windows")]
    {
        let parent = Path::new(exe_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| exe_path.to_string());
        let display = Path::new(exe_path)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| raw_name.to_string());
        (exe_path.to_lowercase(), display, parent)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let parent = Path::new(exe_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| exe_path.to_string());
        (exe_path.to_string(), raw_name.to_string(), parent)
    }
}

/// Scans standard application installation directories.
pub fn list_installed_apps() -> Vec<InstalledApp> {
    let mut results = Vec::new();

    #[cfg(target_os = "macos")]
    {
        let mut dirs = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Applications"));
        }
        for dir in dirs {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("app") {
                        let name = path
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default();
                        results.push(InstalledApp {
                            name,
                            path: path.to_string_lossy().to_string(),
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(var) {
                if let Ok(entries) = std::fs::read_dir(base) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            let name = path
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();
                            results.push(InstalledApp {
                                name,
                                path: path.to_string_lossy().to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    results.sort_by(|a, b| a.name.cmp(&b.name));
    results
}

/// Attempts to locate the `sing-box` kernel binary on the local machine.
pub fn locate_sing_box() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("NETPRISM_SINGBOX_PATH") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    let bin_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };

    // Prefer bundled binary inside macOS `.app/Contents/Resources/` or sibling to executable.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let bundled_sibling = exe_dir.join(bin_name);
            if bundled_sibling.exists() {
                return Some(bundled_sibling);
            }
            let bundled_macos = exe_dir.join("../Resources").join(bin_name);
            if bundled_macos.exists() {
                return Some(bundled_macos);
            }
        }
    }

    let candidates = [
        PathBuf::from("assets").join(bin_name),
        PathBuf::from("/opt/homebrew/bin").join(bin_name),
        PathBuf::from("/usr/local/bin").join(bin_name),
    ];
    for c in candidates {
        if c.exists() {
            return Some(c);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("NetPrism");
    }

    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("NetPrism");
    }

    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("netprism");
    }

    std::env::temp_dir().join("netprism")
}

/// Checks whether the NetPrism Local Root CA is currently trusted in the OS certificate store.
pub fn is_ca_trusted() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("security")
            .args([
                "find-certificate",
                "-c",
                "NetPrism Local Root CA",
                "/Library/Keychains/System.keychain",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("certutil")
            .args(["-verifystore", "ROOT", "NetPrism Local Root CA"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Prompts OS administrator approval to install and trust the NetPrism Root CA.
pub fn install_ca_cert_interactive(cert_path: &Path) -> Result<String, String> {
    let p = cert_path.display().to_string();
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "do shell script \"security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain '{}'\" with administrator privileges",
            p.replace('\'', "")
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("无法拉起授权弹窗: {}", e))?;
        if out.status.success() {
            Ok("NetPrism Root CA 已安装并受系统信任".into())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                "用户取消了安装或授权失败".into()
            } else {
                err
            })
        }
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("certutil")
            .args(["-addstore", "-f", "ROOT", &p])
            .output()
            .map_err(|e| format!("执行 certutil 失败: {}", e))?;
        if out.status.success() {
            Ok("NetPrism Root CA 已安装至 ROOT 证书存储".into())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = p;
        Err("当前平台暂不支持一键安装 CA，请手动运行预览命令".into())
    }
}

/// Applies or clears the OS HTTP/HTTPS/SOCKS system proxy using the default LAN bypass list.
pub fn apply_system_proxy(host: &str, port: u16, enable: bool) -> Result<String, String> {
    let defaults = [
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "*.local".to_string(),
        "169.254/16".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "*.lan".to_string(),
        "*.internal".to_string(),
        "*.orb.local".to_string(),
        "*.ts.net".to_string(),
    ];
    apply_system_proxy_with_bypass(host, port, enable, &defaults)
}

/// Applies or clears the OS HTTP/HTTPS/SOCKS system proxy with a custom bypass domain list.
pub fn apply_system_proxy_with_bypass(
    host: &str,
    port: u16,
    enable: bool,
    bypass: &[String],
) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let service = detect_macos_primary_service();
        let port_str = port.to_string();
        let mut cmds: Vec<Vec<String>> = if enable {
            vec![
                vec!["-setwebproxy".into(), service.clone(), host.into(), port_str.clone()],
                vec!["-setsecurewebproxy".into(), service.clone(), host.into(), port_str.clone()],
                vec!["-setsocksfirewallproxy".into(), service.clone(), host.into(), port_str.clone()],
            ]
        } else {
            vec![
                vec!["-setwebproxystate".into(), service.clone(), "off".into()],
                vec!["-setsecurewebproxystate".into(), service.clone(), "off".into()],
                vec!["-setsocksfirewallproxystate".into(), service.clone(), "off".into()],
            ]
        };
        if enable {
            let mut bypass_cmd = vec!["-setproxybypassdomains".into(), service.clone()];
            let clean_bypass: Vec<String> = bypass
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if clean_bypass.is_empty() {
                bypass_cmd.push("127.0.0.1".into());
                bypass_cmd.push("localhost".into());
            } else {
                bypass_cmd.extend(clean_bypass);
            }
            cmds.push(bypass_cmd);
        }
        for (idx, args) in cmds.iter().enumerate() {
            let out = std::process::Command::new("networksetup")
                .args(args)
                .output()
                .map_err(|e| format!("执行 networksetup 失败: {}", e))?;
            if !out.status.success() {
                // Roll back partially applied proxy flags on enable failure.
                if enable && idx > 0 {
                    for flag in ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"] {
                        let _ = std::process::Command::new("networksetup")
                            .args([flag, &service, "off"])
                            .output();
                    }
                }
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
        }
        // Track enabled macOS services and clear any service pointing at our local port on disable
        // (fixes stuck Ethernet/USB proxy when TUN changes default route).
        static LAST_MACOS_SERVICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        if enable {
            if let Ok(mut g) = LAST_MACOS_SERVICES.lock() {
                if !g.iter().any(|s| s == &service) {
                    g.push(service.clone());
                }
            }
        } else {
            let mut extra: Vec<String> = LAST_MACOS_SERVICES
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            if !extra.iter().any(|s| s == "Wi-Fi") {
                extra.push("Wi-Fi".to_string());
            }
            if let Ok(list_out) = std::process::Command::new("networksetup")
                .arg("-listallnetworkservices")
                .output()
            {
                let text = String::from_utf8_lossy(&list_out.stdout);
                for line in text.lines().skip(1) {
                    let svc = line.trim().trim_start_matches('*').trim();
                    if !svc.is_empty() && svc != service && !extra.iter().any(|s| s == svc) {
                        if is_macos_service_pointing_at_port(svc, port) {
                            extra.push(svc.to_string());
                        }
                    }
                }
            }
            for svc in extra {
                if svc != service {
                    for flag in ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"] {
                        let _ = std::process::Command::new("networksetup")
                            .args([flag, &svc, "off"])
                            .output();
                    }
                }
            }
        }
        Ok(if enable {
            format!("已为 [{}] 开启系统代理 {}:{}（{} 项绕过域名）", service, host, port, bypass.len())
        } else {
            format!("已关闭 [{}] 系统代理", service)
        })
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if enable {
            let server = format!("{}:{}", host, port);
            let mut bypass_parts: Vec<String> = bypass
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if bypass_parts.is_empty() {
                bypass_parts.extend(["localhost".into(), "127.*".into(), "192.168.*".into()]);
            }
            if !bypass_parts.iter().any(|s| s == "<local>") {
                bypass_parts.push("<local>".into());
            }
            let bypass_str = bypass_parts.join(";");
            let o1 = std::process::Command::new("reg")
                .args(["add", key, "/v", "ProxyServer", "/d", &server, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("执行 reg 失败: {}", e))?;
            if !o1.status.success() {
                return Err(String::from_utf8_lossy(&o1.stderr).trim().to_string());
            }
            let o2 = std::process::Command::new("reg")
                .args(["add", key, "/v", "ProxyOverride", "/d", &bypass_str, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("执行 reg 失败: {}", e))?;
            if !o2.status.success() {
                return Err(String::from_utf8_lossy(&o2.stderr).trim().to_string());
            }
            let out = std::process::Command::new("reg")
                .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("执行 reg 失败: {}", e))?;
            if out.status.success() {
                Ok(format!("已开启 Windows 系统代理 {}（含 {} 项绕过）", server, bypass_parts.len()))
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        } else {
            let out = std::process::Command::new("reg")
                .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("执行 reg 失败: {}", e))?;
            if out.status.success() {
                Ok("已关闭 Windows 系统代理".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (host, port, enable, bypass);
        Err("当前平台暂不支持一键切换系统代理".into())
    }
}

/// Checks whether NetPrism is configured to launch automatically at OS login.
pub fn is_launch_at_login_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| {
                PathBuf::from(h)
                    .join("Library/LaunchAgents/com.netprism.desktop.plist")
                    .exists()
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "NetPrism",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Enables or disables launch at OS login (macOS LaunchAgent / Windows HKCU Run).
pub fn set_launch_at_login(enable: bool) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").ok_or_else(|| "无法获取 HOME 目录".to_string())?;
        let agents_dir = PathBuf::from(home).join("Library/LaunchAgents");
        let plist_path = agents_dir.join("com.netprism.desktop.plist");
        if !enable {
            let _ = std::fs::remove_file(&plist_path);
            return Ok("已关闭开机自动启动".into());
        }
        std::fs::create_dir_all(&agents_dir)
            .map_err(|e| format!("无法创建 LaunchAgents 目录: {}", e))?;
        let exe = std::env::current_exe()
            .ok()
            .filter(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("/Applications/NetPrism.app/Contents/MacOS/netprism-app"));
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.netprism.desktop</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#,
            exe.display()
        );
        std::fs::write(&plist_path, plist)
            .map_err(|e| format!("写入 LaunchAgent 失败: {}", e))?;
        Ok("已开启开机自动启动 (LaunchAgent)".into())
    }
    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        if enable {
            let exe = std::env::current_exe()
                .map_err(|e| format!("无法获取当前程序路径: {}", e))?;
            let val = format!("\"{}\"", exe.display());
            let out = std::process::Command::new("reg")
                .args(["add", key, "/v", "NetPrism", "/t", "REG_SZ", "/d", &val, "/f"])
                .output()
                .map_err(|e| format!("执行 reg 失败: {}", e))?;
            if out.status.success() {
                Ok("已开启 Windows 开机自动启动".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        } else {
            let _ = std::process::Command::new("reg")
                .args(["delete", key, "/v", "NetPrism", "/f"])
                .output();
            Ok("已关闭 Windows 开机自动启动".into())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = enable;
        Err("当前平台暂不支持开机自启".into())
    }
}

/// Opens a native OS file picker for importing JSON / `.conf` / subscription files.
pub fn pick_text_file_native(prompt: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let safe = prompt.replace('"', "'");
        let script = format!("POSIX path of (choose file with prompt \"{}\")", safe);
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!path.is_empty()).then_some(path)
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let safe = prompt.replace('\'', "");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '{}'; $d.Filter = 'Proxy & Config Files (*.yaml;*.yml;*.json;*.conf;*.txt;*.sgmodule;*.list)|*.yaml;*.yml;*.json;*.conf;*.txt;*.sgmodule;*.list|All Files (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') {{ Write-Output $d.FileName }}",
            safe
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!path.is_empty()).then_some(path)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = prompt;
        None
    }
}

/// Reveals a local file or directory in Finder (macOS) or Explorer (Windows).
pub fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("文件路径为空".into());
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("open")
            .args(["-R", trimmed])
            .status()
            .map_err(|e| format!("无法打开 Finder: {}", e))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("无法定位文件: {}", trimmed))
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let normalized = trimmed.replace('/', "\\");
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", normalized))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("无法打开资源管理器: {}", e))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = trimmed;
        Err("当前平台暂不支持定位文件".into())
    }
}

/// Checks whether the OS system proxy is currently enabled and pointing at `host:port`.
pub fn is_system_proxy_enabled_for(host: &str, port: u16) -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil").arg("--proxy").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut map = HashMap::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            let p_str = port.to_string();
            let http_ok = map.get("HTTPEnable").map(|s| s.as_str()) == Some("1")
                && map.get("HTTPProxy").map(|s| s.as_str()) == Some(host)
                && map.get("HTTPPort").map(|s| s.as_str()) == Some(p_str.as_str());
            let https_ok = map.get("HTTPSEnable").map(|s| s.as_str()) == Some("1")
                && map.get("HTTPSProxy").map(|s| s.as_str()) == Some(host)
                && map.get("HTTPSPort").map(|s| s.as_str()) == Some(p_str.as_str());
            return http_ok || https_ok;
        }
        false
    }
    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enabled = std::process::Command::new("reg")
            .args(["query", key, "/v", "ProxyEnable"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("0x1"))
            .unwrap_or(false);
        if !enabled {
            return false;
        }
        let target = format!("{}:{}", host, port);
        std::process::Command::new("reg")
            .args(["query", key, "/v", "ProxyServer"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&target))
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (host, port);
        false
    }
}

/// Returns a human-readable label for the OS network service that receives system proxy settings.
pub fn active_proxy_service_name() -> String {
    #[cfg(target_os = "macos")]
    {
        detect_macos_primary_service()
    }
    #[cfg(target_os = "windows")]
    {
        "Windows WinINET".into()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "Default Interface".into()
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_primary_service() -> String {
    let services: Vec<String> = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .ok()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .skip(1)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('*'))
                .collect()
        })
        .unwrap_or_default();

    // 1. Query actual default route BSD interface (e.g. `en0`, `en5`).
    if let Ok(rt_out) = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
    {
        let rt_text = String::from_utf8_lossy(&rt_out.stdout);
        let default_iface = rt_text
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:").map(|v| v.trim().to_string()));
        if let Some(iface) = default_iface {
            if let Ok(hp_out) = std::process::Command::new("networksetup")
                .arg("-listallhardwareports")
                .output()
            {
                let hp_text = String::from_utf8_lossy(&hp_out.stdout);
                let mut cur_port: Option<String> = None;
                for line in hp_text.lines() {
                    let t = line.trim();
                    if let Some(p) = t.strip_prefix("Hardware Port:") {
                        cur_port = Some(p.trim().to_string());
                    } else if let Some(dev) = t.strip_prefix("Device:") {
                        if dev.trim() == iface {
                            if let Some(name) = cur_port.take() {
                                if services.iter().any(|s| s == &name) {
                                    return name;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback to Wi-Fi or first enabled network service.
    if services.iter().any(|s| s == "Wi-Fi") {
        return "Wi-Fi".into();
    }
    if let Some(first) = services.first() {
        return first.clone();
    }
    "Wi-Fi".into()
}

pub fn ca_install_command_preview(cert_path: &Path) -> String {
    let p = cert_path.display();
    #[cfg(target_os = "macos")]
    {
        format!(
            "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{}\"",
            p
        )
    }
    #[cfg(target_os = "windows")]
    {
        format!("certutil -addstore -f \"ROOT\" \"{}\"", p)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        format!("sudo cp \"{}\" /usr/local/share/ca-certificates/ && sudo update-ca-certificates", p)
    }
}

pub fn system_proxy_command_preview(host: &str, port: u16, enable: bool) -> String {
    #[cfg(target_os = "macos")]
    {
        if enable {
            format!(
                "networksetup -setwebproxy Wi-Fi {host} {port} && networksetup -setsecurewebproxy Wi-Fi {host} {port}"
            )
        } else {
            "networksetup -setwebproxystate Wi-Fi off && networksetup -setsecurewebproxystate Wi-Fi off".into()
        }
    }
    #[cfg(target_os = "windows")]
    {
        if enable {
            format!(
                "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyEnable /t REG_DWORD /d 1 /f && reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyServer /d {host}:{port} /f"
            )
        } else {
            "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyEnable /t REG_DWORD /d 0 /f".into()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if enable {
            format!("export http_proxy=http://{host}:{port} https_proxy=http://{host}:{port}")
        } else {
            "unset http_proxy https_proxy".into()
        }
    }
}

/// Resolves the owning OS process `(pid, name)` for a loopback TCP client ephemeral port.
pub fn resolve_local_tcp_process(local_port: u16) -> Option<(u32, String)> {
    let my_pid = std::process::id();

    #[cfg(target_os = "macos")]
    {
        let port_arg = format!("-iTCP:{}", local_port);
        let out = std::process::Command::new("lsof")
            .args(["-nP", &port_arg, "-sTCP:ESTABLISHED", "-Fpc"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut cur_pid: Option<u32> = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix('p') {
                cur_pid = rest.trim().parse::<u32>().ok();
            } else if let Some(name) = line.strip_prefix('c') {
                if let Some(pid) = cur_pid {
                    if pid != my_pid && !name.trim().is_empty() {
                        return Some((pid, name.trim().to_string()));
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        let needle = format!("127.0.0.1:{}", local_port);
        let out = std::process::Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[1] == needle {
                if let Ok(pid) = cols[4].parse::<u32>() {
                    if pid != my_pid {
                        let mut sys = System::new_with_specifics(
                            RefreshKind::new().with_processes(ProcessRefreshKind::new()),
                        );
                        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
                        let name = sys
                            .process(sysinfo::Pid::from_u32(pid))
                            .map(|p| p.name().to_string_lossy().to_string())
                            .unwrap_or_else(|| format!("pid-{}", pid));
                        return Some((pid, name));
                    }
                }
            }
        }
        None
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (local_port, my_pid);
        None
    }
}

/// Extracts a macOS `.app` bundle icon as a cached 48x48 PNG inside `cache_dir`.
pub fn extract_app_icon_png(app_bundle_or_dir: &str, cache_dir: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let bundle = if app_bundle_or_dir.ends_with(".app") {
            app_bundle_or_dir
        } else if let Some(idx) = app_bundle_or_dir.find(".app/") {
            &app_bundle_or_dir[..idx + 4]
        } else {
            return None;
        };

        let bundle_path = Path::new(bundle);
        if !bundle_path.exists() {
            return None;
        }

        let hash = fnv1a_64(bundle.as_bytes());
        let out_path = cache_dir.join(format!("{:016x}.png", hash));
        if out_path.exists() {
            return Some(out_path);
        }

        let resources_dir = bundle_path.join("Contents/Resources");
        let mut icns_path: Option<PathBuf> = None;

        let info_plist = bundle_path.join("Contents/Info.plist");
        if info_plist.exists() {
            if let Ok(out) = std::process::Command::new("plutil")
                .args(["-extract", "CFBundleIconFile", "raw", "-o", "-"])
                .arg(&info_plist)
                .output()
            {
                if out.status.success() {
                    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !raw.is_empty() {
                        let fname = if raw.ends_with(".icns") {
                            raw
                        } else {
                            format!("{}.icns", raw)
                        };
                        let candidate = resources_dir.join(fname);
                        if candidate.exists() {
                            icns_path = Some(candidate);
                        }
                    }
                }
            }
        }

        if icns_path.is_none() {
            if let Ok(entries) = std::fs::read_dir(&resources_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("icns") {
                        icns_path = Some(p);
                        break;
                    }
                }
            }
        }

        let icns = icns_path?;
        std::fs::create_dir_all(cache_dir).ok()?;
        let status = std::process::Command::new("/usr/bin/sips")
            .args(["-s", "format", "png", "-Z", "48"])
            .arg(&icns)
            .arg("--out")
            .arg(&out_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;

        if status.success() && out_path.exists() {
            Some(out_path)
        } else {
            None
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app_bundle_or_dir, cache_dir);
        None
    }
}

#[cfg(target_os = "macos")]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Opens a native OS folder selection dialog and returns the chosen path.
pub fn pick_directory_native(prompt: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let safe = prompt.replace('"', "'");
        let script = format!("POSIX path of (choose folder with prompt \"{}\")", safe);
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let trimmed = if path.len() > 1 {
            path.trim_end_matches('/').to_string()
        } else {
            path
        };
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    #[cfg(target_os = "windows")]
    {
        let safe = prompt.replace('\'', "");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '{}'; if ($d.ShowDialog() -eq 'OK') {{ Write-Output $d.SelectedPath }}",
            safe
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if path.is_empty() { None } else { Some(path) }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = prompt;
        None
    }
}

/// Checks whether the privileged `netprism-daemon` helper is installed/running.
pub fn is_daemon_installed() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/Library/LaunchDaemons/com.netprism.daemon.plist").exists()
            || Path::new("/tmp/netprism-daemon.sock").exists()
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("sc")
            .args(["query", "NetPrismDaemon"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Prompts administrator approval to install the privileged `netprism-daemon` helper for passwordless TUN.
pub fn install_daemon_interactive() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let mut daemon_bin: Option<PathBuf> = None;
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sib = dir.join("netprism-daemon");
                if sib.exists() {
                    daemon_bin = Some(sib);
                }
            }
        }
        if daemon_bin.is_none() {
            let fallback = PathBuf::from("target/release/netprism-daemon");
            if fallback.exists() {
                daemon_bin = Some(fallback);
            }
        }
        let Some(src_bin) = daemon_bin else {
            return Err("未找到 netprism-daemon 二进制文件，请使用打包后的 NetPrism.app".into());
        };
        let singbox_src = locate_sing_box();
        let (singbox_copy_cmd, singbox_env_path) = match &singbox_src {
            Some(p) => {
                let s = p.display().to_string().replace('\'', "");
                (
                    format!("cp '{}' /usr/local/bin/netprism-sing-box && chmod 755 /usr/local/bin/netprism-sing-box && ", s),
                    "/usr/local/bin/netprism-sing-box".to_string(),
                )
            }
            None => (String::new(), "/opt/homebrew/bin/sing-box".to_string()),
        };

        let plist_content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.netprism.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/netprism-daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NETPRISM_SINGBOX_PATH</key><string>{singbox_env_path}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#
        );
        let tmp_plist = std::env::temp_dir().join("com.netprism.daemon.plist");
        std::fs::write(&tmp_plist, plist_content)
            .map_err(|e| format!("写入临时 plist 失败: {}", e))?;

        let src_str = src_bin.display().to_string().replace('\'', "");
        let plist_str = tmp_plist.display().to_string().replace('\'', "");
        let shell_cmd = format!(
            "mkdir -p /usr/local/bin && {singbox_copy_cmd}cp '{}' /usr/local/bin/netprism-daemon && chmod 755 /usr/local/bin/netprism-daemon && cp '{}' /Library/LaunchDaemons/com.netprism.daemon.plist && chmod 644 /Library/LaunchDaemons/com.netprism.daemon.plist && (launchctl bootout system /Library/LaunchDaemons/com.netprism.daemon.plist 2>/dev/null || true) && launchctl bootstrap system /Library/LaunchDaemons/com.netprism.daemon.plist",
            src_str, plist_str
        );
        let script = format!("do shell script \"{}\" with administrator privileges", shell_cmd);
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("无法拉起管理员授权弹窗: {}", e))?;
        let _ = std::fs::remove_file(&tmp_plist);
        if out.status.success() {
            Ok("Helper 守护进程已安装并启动，后续开启 TUN 无需再输密码".into())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                "用户取消了安装或授权失败".into()
            } else {
                err
            })
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("当前平台请以管理员权限运行 netprism-daemon 服务".into())
    }
}

/// Runs DNS resolution, TCP handshake probe, and Ping diagnostics against a target host or URL.
pub fn run_network_diagnostics(raw_host: &str) -> String {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::{Duration, Instant};

    let stripped = raw_host
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw_host.trim().strip_prefix("http://"))
        .unwrap_or(raw_host.trim());
    let host_port = stripped.split('/').next().unwrap_or(stripped).trim();
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map(|(ip, _)| ip).unwrap_or(rest)
    } else if host_port.matches(':').count() == 1 {
        host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port)
    } else {
        host_port
    };

    if host.is_empty() || host.starts_with('-') {
        return "请输入有效的域名或 IP 地址".into();
    }

    let mut report = Vec::new();
    report.push(format!("目标主机: {}", host));

    // 1. DNS Resolution
    let dns_start = Instant::now();
    match (host, 443).to_socket_addrs() {
        Ok(iter) => {
            let elapsed = dns_start.elapsed().as_millis();
            let ips: Vec<String> = iter.take(4).map(|sa| sa.ip().to_string()).collect();
            if ips.is_empty() {
                report.push("DNS 解析: 无返回地址".into());
            } else {
                report.push(format!("DNS 解析 ({} ms): {}", elapsed, ips.join(", ")));
            }
        }
        Err(e) => {
            report.push(format!("DNS 解析失败: {}", e));
        }
    }

    // 2. TCP Connect Probe (:443 then :80)
    let mut tcp_ok = false;
    for port in [443u16, 80u16] {
        if let Ok(mut addrs) = (host, port).to_socket_addrs() {
            if let Some(sa) = addrs.next() {
                let t0 = Instant::now();
                if TcpStream::connect_timeout(&sa, Duration::from_millis(2500)).is_ok() {
                    report.push(format!(
                        "TCP 握手 ({}:{}): 成功 ({} ms)",
                        sa.ip(),
                        port,
                        t0.elapsed().as_millis()
                    ));
                    tcp_ok = true;
                    break;
                }
            }
        }
    }
    if !tcp_ok {
        report.push("TCP 握手 (:443 / :80): 连接超时或被拒绝".into());
    }

    // 3. ICMP Ping summary
    #[cfg(target_os = "macos")]
    let ping_res = std::process::Command::new("ping")
        .args(["-c", "3", "-t", "4", host])
        .output();
    #[cfg(target_os = "windows")]
    let ping_res = std::process::Command::new("ping")
        .args(["-n", "3", "-w", "2000", host])
        .output();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let ping_res = std::process::Command::new("ping")
        .args(["-c", "3", "-W", "3", host])
        .output();

    match ping_res {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let summary: Vec<&str> = stdout
                .lines()
                .filter(|l| {
                    l.contains("packet loss")
                        || l.contains("round-trip")
                        || l.contains("rtt ")
                        || l.contains("Lost =")
                        || l.contains("Average =")
                })
                .collect();
            if summary.is_empty() {
                report.push(format!("Ping: 退出码 {}", out.status.code().unwrap_or(-1)));
            } else {
                for line in summary {
                    report.push(format!("Ping: {}", line.trim()));
                }
            }
        }
        Err(e) => {
            report.push(format!("Ping 不可用: {}", e));
        }
    }

    report.join("\n")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub interface: String,
}

/// Discovers active devices on the local LAN via OS ARP table (for Surge Gateway / Ponte inspection).
pub fn list_lan_devices() -> Vec<LanDevice> {
    let mut devices = Vec::new();
    let mut seen = std::collections::HashSet::new();

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("arp").arg("-an").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                // Format: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
                let Some(start_ip) = line.find('(') else {
                    continue;
                };
                let Some(end_ip) = line[start_ip..].find(')') else {
                    continue;
                };
                let ip = line[start_ip + 1..start_ip + end_ip].trim().to_string();
                let Some(at_idx) = line.find(" at ") else {
                    continue;
                };
                let after_at = &line[at_idx + 4..];
                let mac = after_at.split_whitespace().next().unwrap_or("").to_string();
                if mac.is_empty()
                    || mac == "(incomplete)"
                    || mac.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
                    || ip.ends_with(".255")
                    || ip.starts_with("224.")
                    || ip.starts_with("239.")
                {
                    continue;
                }
                let iface = line
                    .find(" on ")
                    .and_then(|i| line[i + 4..].split_whitespace().next())
                    .unwrap_or("en0")
                    .to_string();
                if seen.insert(ip.clone()) {
                    devices.push(LanDevice {
                        ip,
                        mac,
                        interface: iface,
                    });
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("arp").arg("-a").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[2].eq_ignore_ascii_case("dynamic") {
                    let ip = cols[0].to_string();
                    let mac = cols[1].replace('-', ":");
                    if seen.insert(ip.clone()) {
                        devices.push(LanDevice {
                            ip,
                            mac,
                            interface: "LAN".into(),
                        });
                    }
                }
            }
        }
    }

    let _ = &mut seen;
    devices
}

/// Checks whether kernel IPv4 forwarding is enabled (required for Gateway Mode).
pub fn is_ip_forwarding_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("sysctl")
            .args(["-n", "net.inet.ip.forwarding"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Enables or disables kernel IPv4 forwarding via administrator authorization (Surge Gateway Mode).
pub fn set_gateway_mode_interactive(enable: bool) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let val = if enable { "1" } else { "0" };
        let script = format!(
            "do shell script \"sysctl -w net.inet.ip.forwarding={}\" with administrator privileges",
            val
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("无法拉起管理员授权弹窗: {}", e))?;
        if out.status.success() {
            Ok(if enable {
                "网关路由模式 (IP Forwarding) 已开启，局域网设备可将本机设为网关".into()
            } else {
                "网关路由模式 (IP Forwarding) 已关闭".into()
            })
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                "用户取消了授权或操作失败".into()
            } else {
                err
            })
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = enable;
        Err("请在操作系统网络设置中手动开启 IP 转发 / ICS 共享".into())
    }
}

/// Locates the bundled wallpapers directory (inside `.app/Contents/Resources/wallpapers` or repo `assets/wallpapers`).
pub fn locate_wallpapers_dir() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidates = [
                dir.join("../Resources/wallpapers"),
                dir.join("wallpapers"),
            ];
            for c in candidates {
                if c.is_dir() {
                    return Some(c);
                }
            }
        }
    }
    for rel in ["assets/wallpapers", "NetPrism/assets/wallpapers"] {
        let p = PathBuf::from(rel);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

/// Opens a native OS image file picker (PNG/JPG/WebP) for custom background wallpapers.
pub fn pick_image_file_native(prompt: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let escaped = prompt.replace('"', "'");
        let script = format!(
            "POSIX path of (choose file of type {{\"public.image\"}} with prompt \"{}\")",
            escaped
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()?;
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.OpenFileDialog; $f.Title = '{}'; $f.Filter = 'Images|*.png;*.jpg;*.jpeg;*.webp;*.bmp'; if ($f.ShowDialog() -eq 'OK') {{ Write-Output $f.FileName }}",
            prompt.replace('\'', "''")
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()
            .ok()?;
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = prompt;
        None
    }
}

/// Detects the primary local LAN IPv4 address for LAN proxy / mobile CA cert sharing.
pub fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let addr = sock.local_addr().ok()?;
    match addr.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4.to_string()),
        _ => None,
    }
}

/// Detects an active OS or environment proxy URL (`http://host:port` or `socks5://host:port`)
/// so subscription/module fetches can automatically fall back through an existing proxy.
pub fn detect_active_system_proxy() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let t = val.trim();
            if t.starts_with("http://")
                || t.starts_with("https://")
                || t.starts_with("socks5://")
                || t.starts_with("socks5h://")
            {
                return Some(t.to_string());
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil").arg("--proxy").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut map = HashMap::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            if map.get("HTTPSEnable").map(|s| s.as_str()) == Some("1") {
                if let (Some(h), Some(p)) = (map.get("HTTPSProxy"), map.get("HTTPSPort")) {
                    if !h.is_empty() && !p.is_empty() {
                        return Some(format!("http://{}:{}", h, p));
                    }
                }
            }
            if map.get("HTTPEnable").map(|s| s.as_str()) == Some("1") {
                if let (Some(h), Some(p)) = (map.get("HTTPProxy"), map.get("HTTPPort")) {
                    if !h.is_empty() && !p.is_empty() {
                        return Some(format!("http://{}:{}", h, p));
                    }
                }
            }
            if map.get("SOCKSEnable").map(|s| s.as_str()) == Some("1") {
                if let (Some(h), Some(p)) = (map.get("SOCKSProxy"), map.get("SOCKSPort")) {
                    if !h.is_empty() && !p.is_empty() {
                        return Some(format!("socks5://{}:{}", h, p));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enabled = std::process::Command::new("reg")
            .args(["query", key, "/v", "ProxyEnable"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("0x1"))
            .unwrap_or(false);
        if enabled {
            if let Ok(out) = std::process::Command::new("reg")
                .args(["query", key, "/v", "ProxyServer"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if line.contains("ProxyServer") {
                        if let Some(val) = line.split_whitespace().last() {
                            let clean = val.trim();
                            if clean.contains("://") {
                                return Some(clean.to_string());
                            }
                            if let Some((_, hp)) = clean.split_once("https=") {
                                let target = hp.split(';').next().unwrap_or(hp);
                                return Some(format!("http://{}", target));
                            }
                            let target = clean.split(';').next().unwrap_or(clean);
                            if target.contains(':') {
                                return Some(format!("http://{}", target));
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub pid: u32,
    pub process: String,
    pub protocol: String,
    pub bind_addr: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetInterfaceInfo {
    pub name: String,
    pub status: String,
    pub ipv4: String,
    pub ipv6: String,
    pub is_tun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictCheckItem {
    pub title: String,
    pub status: String,
    pub ok: bool,
    pub detail: String,
}

/// Lists local listening TCP (and UDP) sockets with owning process and PID (visual `lsof`/`ss`).
pub fn list_listening_ports() -> Vec<ListeningPort> {
    let mut results = Vec::new();
    let mut seen = std::collections::HashSet::new();

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 9 {
                    continue;
                }
                let process = cols[0].to_string();
                let Ok(pid) = cols[1].parse::<u32>() else {
                    continue;
                };
                let name_field = cols[8];
                if let Some((addr, port_s)) = name_field.rsplit_once(':') {
                    if let Ok(port) = port_s.parse::<u16>() {
                        let key = (pid, "TCP".to_string(), addr.to_string(), port);
                        if seen.insert(key) {
                            results.push(ListeningPort {
                                pid,
                                process,
                                protocol: "TCP".into(),
                                bind_addr: addr.to_string(),
                                port,
                            });
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let mut sys = System::new_with_specifics(
            RefreshKind::new().with_processes(ProcessRefreshKind::new()),
        );
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        if let Ok(out) = std::process::Command::new("netstat").args(["-ano"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 && cols[0].eq_ignore_ascii_case("TCP") && cols[3] == "LISTENING"
                {
                    let local = cols[1];
                    let Ok(pid) = cols[4].parse::<u32>() else {
                        continue;
                    };
                    if let Some((addr, port_s)) = local.rsplit_once(':') {
                        if let Ok(port) = port_s.parse::<u16>() {
                            let pname = sys
                                .process(sysinfo::Pid::from_u32(pid))
                                .map(|p| p.name().to_string_lossy().to_string())
                                .unwrap_or_else(|| format!("PID {}", pid));
                            let key = (pid, "TCP".to_string(), addr.to_string(), port);
                            if seen.insert(key) {
                                results.push(ListeningPort {
                                    pid,
                                    process: pname,
                                    protocol: "TCP".into(),
                                    bind_addr: addr.to_string(),
                                    port,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = &mut seen;
    results.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.process.cmp(&b.process)));
    results
}

/// Safely terminates a process holding a conflicting port (refuses PID 0, 1, or self).
pub fn kill_process_by_pid(pid: u32) -> Result<String, String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("安全保护：拒绝终止系统核心或当前 NetPrism 进程".into());
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .map_err(|e| format!("执行 kill 失败: {}", e))?;
        if status.success() {
            Ok(format!("已向进程 PID {} 发送终止信号 (SIGTERM)", pid))
        } else {
            Err(format!("无法终止 PID {}（可能需要管理员权限）", pid))
        }
    }
    #[cfg(target_os = "windows")]
    {
        let status = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status()
            .map_err(|e| format!("执行 taskkill 失败: {}", e))?;
        if status.success() {
            Ok(format!("已终止进程 PID {}", pid))
        } else {
            Err(format!("无法终止 PID {}", pid))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前平台暂不支持一键结束进程".into())
    }
}

/// Enumerates physical and virtual (`utun`) network interfaces with assigned IPs.
pub fn list_network_interfaces() -> Vec<NetInterfaceInfo> {
    let mut list = Vec::new();

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/sbin/ifconfig").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut cur: Option<NetInterfaceInfo> = None;
            for line in text.lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') {
                    if let Some(item) = cur.take() {
                        if !item.ipv4.is_empty() || !item.ipv6.is_empty() || item.is_tun {
                            list.push(item);
                        }
                    }
                    if let Some((name, rest)) = line.split_once(':') {
                        let nm = name.trim().to_string();
                        let is_tun = nm.starts_with("utun")
                            || nm.starts_with("tun")
                            || nm.starts_with("ppp")
                            || nm.starts_with("tap");
                        let status = if rest.contains("UP") && rest.contains("RUNNING") {
                            "UP".into()
                        } else {
                            "DOWN".into()
                        };
                        cur = Some(NetInterfaceInfo {
                            name: nm,
                            status,
                            ipv4: String::new(),
                            ipv6: String::new(),
                            is_tun,
                        });
                    }
                } else if let Some(ref mut item) = cur {
                    let tr = line.trim();
                    if let Some(rest) = tr.strip_prefix("inet ") {
                        if item.ipv4.is_empty() {
                            item.ipv4 = rest.split_whitespace().next().unwrap_or("").to_string();
                        }
                    } else if let Some(rest) = tr.strip_prefix("inet6 ") {
                        if item.ipv6.is_empty() {
                            item.ipv6 = rest
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .split('%')
                                .next()
                                .unwrap_or("")
                                .to_string();
                        }
                    }
                }
            }
            if let Some(item) = cur.take() {
                if !item.ipv4.is_empty() || !item.ipv6.is_empty() || item.is_tun {
                    list.push(item);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("ipconfig").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut cur: Option<NetInterfaceInfo> = None;
            for line in text.lines() {
                let tr = line.trim();
                if !line.starts_with(' ') && tr.ends_with(':') {
                    if let Some(item) = cur.take() {
                        if !item.ipv4.is_empty() || !item.ipv6.is_empty() {
                            list.push(item);
                        }
                    }
                    let nm = tr.trim_end_matches(':').to_string();
                    let lower = nm.to_ascii_lowercase();
                    let is_tun = lower.contains("tun")
                        || lower.contains("tap")
                        || lower.contains("wintun")
                        || lower.contains("tailscale")
                        || lower.contains("wireguard");
                    cur = Some(NetInterfaceInfo {
                        name: nm,
                        status: "UP".into(),
                        ipv4: String::new(),
                        ipv6: String::new(),
                        is_tun,
                    });
                } else if let Some(ref mut item) = cur {
                    if tr.contains("IPv4") {
                        if let Some((_, v)) = tr.split_once(':') {
                            item.ipv4 = v.trim().to_string();
                        }
                    } else if tr.contains("IPv6") && item.ipv6.is_empty() {
                        if let Some((_, v)) = tr.split_once(':') {
                            item.ipv6 = v.trim().to_string();
                        }
                    }
                }
            }
            if let Some(item) = cur.take() {
                if !item.ipv4.is_empty() || !item.ipv6.is_empty() {
                    list.push(item);
                }
            }
        }
    }

    list
}

/// Returns a concise kernel IPv4 routing table dump.
pub fn get_routing_table_summary() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("netstat")
            .args(["-rn", "-f", "inet"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.lines().take(50).collect::<Vec<_>>().join("\n");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("route")
            .args(["print", "-4"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.lines().take(50).collect::<Vec<_>>().join("\n");
        }
    }
    "无法读取系统路由表".into()
}

/// Audits potential TUN / VPN / port / CA / daemon conflicts before or during proxy runs.
pub fn run_tun_conflict_audit(
    mixed_port: u16,
    mitm_port: u16,
    dns_port: u16,
) -> Vec<ConflictCheckItem> {
    let mut items = Vec::new();
    let ifaces = list_network_interfaces();
    let active_tuns: Vec<String> = ifaces
        .iter()
        .filter(|i| i.is_tun && !i.ipv4.is_empty())
        .map(|i| format!("{} ({})", i.name, i.ipv4))
        .collect();

    if active_tuns.is_empty() {
        items.push(ConflictCheckItem {
            title: "虚拟网卡 (VPN/TUN) 冲突检测".into(),
            status: "无冲突".into(),
            ok: true,
            detail: "当前没有其他带 IPv4 的活跃 utun 虚拟网卡".into(),
        });
    } else {
        items.push(ConflictCheckItem {
            title: "虚拟网卡 (VPN/TUN) 共存状态".into(),
            status: format!("{} 个活跃", active_tuns.len()),
            ok: active_tuns.len() == 1 && active_tuns[0].contains("172.19.0.1"),
            detail: format!(
                "检测到: {}。已启用 route_exclude_address 避免私网/Tailscale/Docker 抢路由。",
                active_tuns.join(", ")
            ),
        });
    }

    let listeners = list_listening_ports();
    for (label, port) in [
        ("代理混合端口", mixed_port),
        ("MITM 抓包端口", mitm_port),
        ("DNS 捕获端口", dns_port),
    ] {
        let owners: Vec<String> = listeners
            .iter()
            .filter(|l| l.port == port)
            .map(|l| format!("{} (PID {})", l.process, l.pid))
            .collect();
        if owners.is_empty() {
            items.push(ConflictCheckItem {
                title: format!("{} :{}", label, port),
                status: "空闲可用".into(),
                ok: true,
                detail: "端口未被其他进程占用".into(),
            });
        } else {
            let is_self = owners.iter().any(|o| o.to_ascii_lowercase().contains("netprism") || o.to_ascii_lowercase().contains("sing-box"));
            items.push(ConflictCheckItem {
                title: format!("{} :{}", label, port),
                status: if is_self { "NetPrism 运行中" } else { "已被占用" }.into(),
                ok: is_self,
                detail: format!("当前监听进程: {}", owners.join(", ")),
            });
        }
    }

    let daemon_ok = is_daemon_installed();
    items.push(ConflictCheckItem {
        title: "特权 Helper 守护进程 (TUN 免密 / 内核抓包)".into(),
        status: if daemon_ok { "已就绪" } else { "未安装" }.into(),
        ok: daemon_ok,
        detail: if daemon_ok {
            "支持免密开启 TUN 与 utun 原始 tcpdump 抓包".into()
        } else {
            "可在「DNS 与系统」中一键安装以启用免密 TUN 与内核原始抓包".into()
        },
    });

    let ca_ok = is_ca_trusted();
    items.push(ConflictCheckItem {
        title: "Root CA 根证书信任".into(),
        status: if ca_ok { "已信任" } else { "未信任" }.into(),
        ok: ca_ok,
        detail: if ca_ok {
            "HTTPS / HTTP2 解密可无警告工作".into()
        } else {
            "仅影响 HTTPS MITM 解密，不影响普通代理与 Wireshark TCP/TLS 元数据抓包".into()
        },
    });

    items
}

/// Runs a concise hop-by-hop traceroute against `host`.
pub fn run_traceroute(host: &str) -> String {
    let target = host.trim();
    if target.is_empty() {
        return "请输入目标域名或 IP".into();
    }
    #[cfg(target_os = "macos")]
    {
        if target.trim().is_empty() || target.trim().starts_with('-') {
            return "无效的目标主机名或 IP".into();
        }
        match std::process::Command::new("/usr/sbin/traceroute")
            .args(["-n", "-m", "15", "-w", "1", "-q", "1", "--", target])
            .output()
        {
            Ok(out) => {
                let mut text = String::from_utf8_lossy(&out.stdout).to_string();
                let err = String::from_utf8_lossy(&out.stderr);
                if text.trim().is_empty() {
                    text = err.to_string();
                }
                text
            }
            Err(e) => format!("执行 traceroute 失败: {}", e),
        }
    }
    #[cfg(target_os = "windows")]
    {
        if target.trim().is_empty() || target.trim().starts_with('-') {
            return "无效的目标主机名或 IP".into();
        }
        match std::process::Command::new("tracert")
            .args(["-d", "-h", "15", "-w", "1000", target])
            .output()
        {
            Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
            Err(e) => format!("执行 tracert 失败: {}", e),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "当前平台暂不支持 traceroute".into()
    }
}

/// Opens a file on disk in the OS default text editor (no shell interpolation).
pub fn open_in_default_editor(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    if !p.exists() {
        return Err(format!("文件不存在: {}", path));
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("open")
            .args(["-t", path])
            .status()
            .map_err(|e| format!("无法拉起默认文本编辑器: {}", e))?;
        if status.success() {
            return Ok(());
        }
        let fallback = std::process::Command::new("open")
            .arg(path)
            .status()
            .map_err(|e| format!("无法打开文件: {}", e))?;
        if fallback.success() {
            Ok(())
        } else {
            Err("系统编辑器返回异常退出码".into())
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("notepad.exe")
            .arg(path)
            .creation_flags(0x08000000)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法启动 notepad.exe: {}", e))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法启动默认编辑器: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_running_apps_without_panicking() {
        let apps = list_running_apps();
        assert!(!apps.is_empty(), "expected at least one running process");
        assert!(apps.iter().all(|a| !a.exe_path.is_empty()));
    }

    #[test]
    fn previews_platform_commands() {
        let ca_cmd = ca_install_command_preview(Path::new("/tmp/netprism-ca.crt"));
        assert!(ca_cmd.contains("netprism-ca.crt"));
        let proxy_cmd = system_proxy_command_preview("127.0.0.1", 18888, true);
        assert!(proxy_cmd.contains("18888"));
    }

    #[test]
    fn checks_ca_trust_without_panicking() {
        let _ = is_ca_trusted();
    }

    #[test]
    fn resolves_local_tcp_process_without_panicking() {
        let _ = resolve_local_tcp_process(65534);
    }

    #[test]
    fn extracts_macos_app_icon_if_available() {
        #[cfg(target_os = "macos")]
        {
            let candidate = [
                "/System/Applications/Calculator.app",
                "/Applications/Safari.app",
            ]
            .into_iter()
            .find(|p| Path::new(p).exists());
            if let Some(app_path) = candidate {
                let cache = std::env::temp_dir()
                    .join(format!("netprism-icon-test-{}", std::process::id()));
                let png = extract_app_icon_png(app_path, &cache);
                assert!(png.as_ref().map(|p| p.exists()).unwrap_or(false));
                let _ = std::fs::remove_dir_all(&cache);
            }
        }
    }

    #[test]
    fn runs_diagnostics_and_checks_daemon_without_panicking() {
        let _ = is_daemon_installed();
        let report = run_network_diagnostics("127.0.0.1");
        assert!(report.contains("目标主机: 127.0.0.1"));
        assert!(report.contains("DNS"));
    }

    #[test]
    fn lists_lan_devices_and_checks_forwarding_without_panicking() {
        let _ = list_lan_devices();
        let _ = is_ip_forwarding_enabled();
    }

    #[test]
    fn scans_listening_ports_interfaces_and_conflicts() {
        let _ = list_listening_ports();
        let _ = list_network_interfaces();
        let checks = run_tun_conflict_audit(7890, 18888, 18853);
        assert!(checks.len() >= 5);
        assert!(!get_routing_table_summary().is_empty());
    }
}

#[cfg(target_os = "macos")]
fn is_macos_service_pointing_at_port(service: &str, port: u16) -> bool {
    let port_needle = format!("Port: {}", port);
    for flag in ["-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"] {
        if let Ok(out) = std::process::Command::new("networksetup")
            .args([flag, service])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("Enabled: Yes")
                && (text.contains("Server: 127.0.0.1") || text.contains("Server: localhost"))
                && text.contains(&port_needle)
            {
                return true;
            }
        }
    }
    false
}
