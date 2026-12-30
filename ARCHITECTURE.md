# NetPrism 架构设计

> 精简、高性能、零 WebView 的跨平台桌面代理与抓包改包中枢（macOS / Windows）。

## 1. 设计目标

- **极致轻量与快速响应**：UI 基于 **GPUI 0.3**（macOS Metal / Windows DirectX GPU 渲染），无 WebView、无 JS IPC 序列化开销。
- **应用 / 多进程级代理分流**：支持按进程名、可执行路径或安装目录（`.app` / 游戏根目录正则）将不同游戏或应用绑定到不同的出口节点，完整保留低延迟 TCP + UDP。
- **全面抓包与改包**：内置纯 Rust MITM 引擎（`tokio` + `hyper` + `rustls` + `rcgen`），支持 HTTP/HTTPS 解密、Header/Body 改写、Map Local、大 Body 磁盘溢出与 Ring Buffer 内存上限控制。
- **精准解耦的混合双引擎**：底层协议与 TUN 交由成熟的 `sing-box` 内核处理，控制面、进程管理、订阅转换与抓包改包完全由 Rust 实现。

## 2. Cargo Workspace 结构

```text
NetPrism/
├── Cargo.toml                  # Workspace 清单与共享依赖
├── ARCHITECTURE.md             # 本文档
└── crates/
    ├── core/      (netprism-core)      # 数据模型、订阅解析（Clash YAML / URI）、sing-box 路由编译器
    ├── platform/  (netprism-platform)  # macOS & Windows 进程/应用扫描、sing-box 定位、系统命令封装
    ├── mitm/      (netprism-mitm)      # CA 证书签发缓存、HTTP/HTTPS MITM 代理、Rewrite/MapLocal、抓包存储
    ├── daemon/    (netprism-daemon)    # 提权守护服务骨架（IPC + sing-box 子进程托管）
    └── app/       (netprism-app)       # GPUI 0.3 原生桌面客户端（4 个核心视图）
```

## 3. 核心流量拓扑（多游戏分流 + 按需抓包回流）

普通游戏流量**完全不经过 MITM 层**，避免额外延迟与 UDP 干扰；开启抓包的应用在完成 TLS 解密与改包后，通过 `auth_user` 精准回流到其原本绑定的代理节点：

```text
[游戏 A / 游戏 B / 普通应用]
       │
       ▼  (TUN 虚拟网卡：TCP + UDP，低延迟)
  sing-box 内核
    ├── 未开启抓包的游戏 A ──(process_path_regex)──▶ 节点 JP-Game-HY2 (直发，零抓包开销)
    ├── 未开启抓包的游戏 B ──(process_path_regex)──▶ 节点 SG-LowLatency-VLESS (直发，零抓包开销)
    └── 开启抓包的应用 C
          ├── UDP/443 (QUIC 降级开关开启时) ────────▶ block (迫使回退 HTTP/2)
          └── TCP ─────────────────────────────────▶ mitm-in (127.0.0.1:18888)
                                                        │
                                                        ▼
                                               [netprism-mitm 引擎]
                                               TLS 解密 / 抓包 / Rewrite / Map Local
                                                        │
                                                        ▼  (SOCKS5 mitm-egress-in, auth_user=<tag>)
                                               sing-box 内核 ──▶ 原目标出口节点
```

## 4. 四阶段路线图

1. **Stage 1（已完成骨架）**：5-crate Workspace、订阅解析、`sing-box` 多进程路由编译器、本机运行进程扫描、提权 Daemon 骨架、GPUI 4 视图框架。
2. **Stage 2（已完成核心引擎）**：ECDSA P-256 CA 动态签发、HTTP/HTTPS MITM 代理、Rewrite / Map Local、Ring Buffer + 64KB 磁盘溢出存储、GPUI 抓包与改包视图。
3. **Stage 3（下一步）**：Breakpoint 断点暂停编辑、WebSocket / SSE 流式抓包、脚本改包（Rhai / JS）、cURL & HAR 导出、应用图标提取、系统级 CA 与系统代理一键安装。
4. **Stage 4（下一步）**：macOS `LaunchDaemon` 与 Windows Service 安装器、Tray / 菜单栏常驻、WinTun 打包与自动更新。

## 5. 本地构建与测试

```bash
# 运行全部单元测试与 MITM 集成测试
cargo test --workspace

# 构建桌面客户端与守护服务
cargo build --workspace

# 启动 GPUI 桌面客户端
cargo run -p netprism-app

# 可选：安装 sing-box 内核（用于实机 TUN / 代理转发）
brew install sing-box   # macOS
```

也可通过环境变量 `NETPRISM_SINGBOX_PATH` 或放置于 `./assets/sing-box` 指定内核路径。
