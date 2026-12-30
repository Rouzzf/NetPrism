# NetPrism v1.0.0

> 基于 **Rust + GPUI 0.3 + sing-box 1.14** 打造的零 WebView、低内存、对标 **Surge for Mac 5 / Clash Verge** 的跨平台代理客户端、抓包改包工作台与极客网络瑞士军刀（macOS / Windows）。

![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-0A84FF)
![Core](https://img.shields.io/badge/Core-sing--box%201.14-30D158)
![UI](https://img.shields.io/badge/UI-GPUI%200.3%20(Native%20Rust)-BF5AF2)
![License](https://img.shields.io/badge/License-MIT-orange)

## 核心特性

### 1. 极致轻量原生界面（零 WebView）
- **GPUI GPU 原生渲染**（macOS Metal / Windows DirectX），透明一体化标题栏、矢量线性图标、实时吞吐双区波形图、完整中文 IME 输入法支持。
- **Surge 5 风格菜单栏控制中心 Popover**：点击顶部状态栏图标即时弹出模糊控制面板，可自定义 2×2 磁贴、实时速率波形与策略组切换。
- **5 套主题 + 原创壁纸 + 高度定制**：内置 `SurgeCarbon`、`SurgeLight`、`ComicPop`（漫画波普描边风）、`SakuraAnime`（樱花二次元）、`CyberMatrix`（赛博霓虹）及 3 套内置高清壁纸，支持本地自定义壁纸、毛玻璃透明度、字体风格、侧边栏折叠/排序/显隐与托盘磁贴定制。

### 2. 完整代理核心与零坑 TUN 增强模式（`sing-box 1.14`）
- **零死锁 TUN**：默认豁免 SSH（`:22`）/ MySQL / PostgreSQL / Redis / SMTP / RDP 及 Termius、TablePlus 等服务端先发包协议的阻塞式 `sniff`，配合 `route_exclude_address` 保护 LAN / Docker / OrbStack / Tailscale / AirDrop，`strict_route: false` 避免多网卡与沙盒冲突。
- **多进程 / 多游戏独立分流**：支持按 macOS `.app` 包（含原生图标提取）、安装目录正则及附加子进程（启动器 / 主程序 / 辅助进程）归入同一分组，绑定独立出站节点，游戏 UDP 直通零 MITM 损耗。
- **Surge 级能力齐备**：
  - 多 Profile 独立配置管理与一键重置纯净配置
  - 策略组（`selector` / `urltest`）与 3 列节点网格 + 并发 TCP 测速 + Clash API 零断流热切换
  - 订阅导入/更新/删除：Surge `[Proxy]`、Clash YAML、`ss / trojan / vless / vmess / hy2 / tuic / socks5` URI、Base64 及 `https://` 在线拉取
  - 内置 13 条实用分流规则（Google / YouTube / OpenAI / Anthropic / GitHub / Telegram / Netflix / X / 广告拦截 / SSH `:22` / 私网 / CN），支持 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR` / `PORT` / `GEOSITE` / `GEOIP` 与实时规则测试器
  - Surge `.sgmodule` 模块导入（含远程 URL 与 `script-path` 自动拉取）、内置 **boa_engine ES2023** 定时脚本（`$persistentStore` / `$notification`）
  - 完整 DNS 管理（DoH / DoT / UDP 国内外分流、Fake-IP、自定义 Hosts）、局域网共享（Allow LAN + 手机 CA 证书 HTTP 下载）、Ponte 远程穿透服务与网关 IPv4 转发模式

### 3. Wireshark + Burp + Charles 全协议抓包改包工作台
- **Wireshark 三栏实时数据包剖析**：支持安装 root Helper 后经 `utun` `tcpdump` 抓获内核原始包（非 root 自动通过 Clash API 代理流 + MITM 合成元数据），内置 L3/L4/L7 协议解析树、16 字节 Hex + ASCII、显示过滤器、Follow Stream 与标准 `.pcap` 导出。
- **全协议应用层会话**：HTTP / HTTPS / HTTP/2 / WebSocket / SOCKS5 TCP+UDP / DNS 抓包，支持 HAR 1.2 导出、cURL 复制、JSON 语法高亮、重放与右键快捷规则。
- **Repeater 请求编辑器**：自由修改 Method / URL / Header / Body 发送并高亮对比上次响应 Diff。
- **两阶段断点 & Rewrite 改包 & 弱网混沌引擎**：Request / Response 断点暂停与改写转发、Header 注入、Map Local、Map Remote、Body 查找替换、ES2023 Surge JS 改写脚本（自动解压 Gzip / Brotli）及延迟 / 限速 / 丢包弱网模拟。

### 4. Kali 启发的内建网络工具箱（瑞士军刀）
- **端口与路由雷达**：监听端口与所属 PID（安全结束冲突进程）、网卡接口、内核路由表、TUN / VPN 冲突体检。
- **多源并行 DNS 实验室 & TLS 深度体检**：并行对比 OS / 本地 / `1.1.1.1` / `8.8.8.8` 解析结果，纯 Rust ASN.1 X.509 证书链、ALPN、协议版本与有效期检查。
- **并发端口与 Banner 扫描 & Traceroute**：读取 SSH / HTTP / DB 服务指纹与逐跳路由追踪。
- **Raw Socket 终端（`nc`）& 本地 TCP 端口转发器**：TCP / UDP / TLS 原始报文收发与免 `ssh -L` 端口转发（可选经 SOCKS5 代理）。
- **编解码与 Diff**：纯本地 `Base64 / URL / Hex / JWT / JSON / SHA-256 / MD5` 转换与 LCS 逐行差异对比。

## 安装与构建

### 下载预编译版本
前往 [Releases](https://github.com/Rouzzf/NetPrism/releases) 下载对应平台的最新构建：
- **macOS (ARM64)**: `NetPrism-macos-arm64.zip`（解压得到 `NetPrism.app`，首次打开若提示未公证，可右键「打开」或执行 `xattr -cr NetPrism.app`）
- **Windows (x64)**: `NetPrism-win64.zip`（含 `netprism-app.exe`、`netprism-daemon.exe` 及壁纸资源；若需完整 TUN 增强模式请确保 `wintun.dll` 位于同目录）

### 可选：macOS 安装免密码 TUN Helper
可在应用内「DNS 与系统 → 一键安装 Helper」完成授权，或手动执行：

```bash
sudo ./scripts/install-daemon-macos.sh install
```

### 从源码构建

```bash
# 运行全部单元测试（含真实 sing-box check 校验）
cargo test --workspace -- --skip live_

# 运行环回集成测试（MITM / HTTP2 / WS / SOCKS5 / DNS / Ponte / Toolkit）
cargo test -p netprism-mitm live_ -- --nocapture

# 打包 macOS Release 应用（本地离线构建）
bash scripts/package-macos.sh
```

Windows 打包请执行 `scripts/package-windows.ps1`（将 `sing-box.exe` 与 `wintun.dll` 放入 `assets/` 可一并打包）。

## 快捷键

- `Cmd+K` / `Ctrl+K`：打开全局命令面板（回车执行首项）
- `Cmd+F` / `Ctrl+F`：聚焦当前页搜索框
- `Esc`：关闭弹窗、选择器或右键菜单
- 抓包会话 / 活动连接行 **右键**：快捷加规则、添加断点、重放、复制 URL / cURL、断开连接

## 目录结构

- `crates/core`：配置模型、Profile 存储、Surge `.sgmodule` / 订阅解析器、`sing-box 1.14` 编译器、路由评估器
- `crates/platform`：跨平台系统集成（CA 信任、系统代理、Helper 安装、图标提取、网卡/端口/路由/冲突检测、Traceroute）
- `crates/mitm`：CA 签发、HTTP/HTTPS/H2/WS/SOCKS5/DNS 抓包代理、断点、Rewrite、ES2023 JS 引擎、Ponte、Wireshark 剖析器、网络工具箱
- `crates/daemon`：特权 Helper 守护进程（`sing-box` 托管与 `utun` 原始抓包 IPC）
- `crates/app`：GPUI 0.3 原生桌面 UI、5 套主题引擎、菜单栏控制中心 Popover 与 11 个功能视图

## License

[MIT](./LICENSE) © 2026 Rouzzf
