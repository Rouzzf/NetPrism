use crate::clash_api::format_bytes;
use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
    setting_row, toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveTab, NetPrismApp, ToolkitSubTab};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};

pub fn render_toolkit(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let sub = app.toolkit_sub_tab;

    if sub == ToolkitSubTab::Hub {
        return render_toolkit_hub(app, cx).into_any_element();
    }

    let (cur_title, cur_kali, cur_fg, cur_bg) = toolkit_meta(sub);
    let siblings: Vec<ToolkitSubTab> = match sub {
        ToolkitSubTab::Radar | ToolkitSubTab::MtrPing | ToolkitSubTab::DnsTls => {
            vec![ToolkitSubTab::Radar, ToolkitSubTab::MtrPing, ToolkitSubTab::DnsTls]
        }
        ToolkitSubTab::ScanPath | ToolkitSubTab::LanWol | ToolkitSubTab::CidrRdap => {
            vec![ToolkitSubTab::ScanPath, ToolkitSubTab::LanWol, ToolkitSubTab::CidrRdap]
        }
        ToolkitSubTab::HttpBench | ToolkitSubTab::WsSse | ToolkitSubTab::SocketFwd => {
            vec![ToolkitSubTab::HttpBench, ToolkitSubTab::WsSse, ToolkitSubTab::SocketFwd]
        }
        ToolkitSubTab::LocalSrv | ToolkitSubTab::DecoderDiff => {
            vec![ToolkitSubTab::LocalSrv, ToolkitSubTab::DecoderDiff]
        }
        ToolkitSubTab::Hub => Vec::new(),
    };

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Sleek Breadcrumb + Sibling Quick-Switch Bar (replaces cramped 11-item wall)
        .child(
            div()
                .px_3()
                .py_2()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .min_w_0()
                        .child(button_subtle(
                            "tk-back-hub",
                            crate::i18n::t("← 工具总览"),
                            cx.listener(|this, _, _, cx| {
                                this.toolkit_sub_tab = ToolkitSubTab::Hub;
                                cx.notify();
                            }),
                        ))
                        .child(
                            div()
                                .truncate()
                                .whitespace_nowrap()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(cur_title),
                        )
                        .child(pill_badge(cur_kali, cur_fg, cur_bg)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .children(siblings.into_iter().map(|s| {
                            let (lbl, _, _, _) = toolkit_meta(s);
                            seg_tab(
                                SharedString::from(format!("tk-sib-{:?}", s)),
                                lbl,
                                sub == s,
                                cx.listener(move |this, _, _, cx| {
                                    this.toolkit_sub_tab = s;
                                    if s == ToolkitSubTab::Radar
                                        && this.listening_ports.is_empty()
                                        && !this.radar_loading
                                    {
                                        this.refresh_network_radar();
                                    }
                                    cx.notify();
                                }),
                            )
                        })),
                ),
        )
        .child(match sub {
            ToolkitSubTab::Hub => div().into_any_element(),
            ToolkitSubTab::Radar => render_radar_pane(app, cx).into_any_element(),
            ToolkitSubTab::DnsTls => render_dns_tls_pane(app, cx).into_any_element(),
            ToolkitSubTab::ScanPath => render_scan_path_pane(app, cx).into_any_element(),
            ToolkitSubTab::SocketFwd => render_socket_fwd_pane(app, cx).into_any_element(),
            ToolkitSubTab::DecoderDiff => render_decoder_diff_pane(app, cx).into_any_element(),
            ToolkitSubTab::MtrPing => crate::views::toolkit_ext::render_mtr_ping_pane(app, cx).into_any_element(),
            ToolkitSubTab::HttpBench => crate::views::toolkit_ext::render_http_bench_pane(app, cx).into_any_element(),
            ToolkitSubTab::WsSse => crate::views::toolkit_ext::render_ws_sse_pane(app, cx).into_any_element(),
            ToolkitSubTab::LocalSrv => crate::views::toolkit_ext::render_local_srv_pane(app, cx).into_any_element(),
            ToolkitSubTab::CidrRdap => crate::views::toolkit_ext::render_cidr_rdap_pane(app, cx).into_any_element(),
            ToolkitSubTab::LanWol => crate::views::toolkit_ext::render_lan_wol_pane(app, cx).into_any_element(),
        })
        .into_any_element()
}

fn toolkit_meta(sub: ToolkitSubTab) -> (&'static str, &'static str, gpui::Rgba, gpui::Rgba) {
    match sub {
        ToolkitSubTab::Hub => (crate::i18n::t("极客工具总览"), "Kali Suite", theme::sys_blue(), theme::tint_blue()),
        ToolkitSubTab::Radar => (crate::i18n::t("端口与路由"), "ss / lsof", theme::sys_blue(), theme::tint_blue()),
        ToolkitSubTab::MtrPing => (crate::i18n::t("MTR 与抖动"), "mtr / ping", theme::sys_blue(), theme::tint_blue()),
        ToolkitSubTab::DnsTls => (crate::i18n::t("DNS 与 TLS"), "dig / openssl", theme::sys_blue(), theme::tint_blue()),
        ToolkitSubTab::ScanPath => (crate::i18n::t("探测与路径"), "nmap / traceroute", theme::sys_amber(), theme::tint_amber()),
        ToolkitSubTab::LanWol => (crate::i18n::t("局域网与唤醒"), "arp-scan / wol", theme::sys_amber(), theme::tint_amber()),
        ToolkitSubTab::CidrRdap => (crate::i18n::t("CIDR 与 RDAP"), "ipcalc / whois", theme::sys_amber(), theme::tint_amber()),
        ToolkitSubTab::HttpBench => (crate::i18n::t("瀑布与压测"), "httpstat / wrk", theme::sys_indigo(), theme::tint_indigo()),
        ToolkitSubTab::WsSse => ("WS / SSE", "websocat", theme::sys_indigo(), theme::tint_indigo()),
        ToolkitSubTab::SocketFwd => (crate::i18n::t("Socket 与转发"), "nc / socat", theme::sys_indigo(), theme::tint_indigo()),
        ToolkitSubTab::LocalSrv => (crate::i18n::t("Webhook 与文件服"), "http.server", theme::sys_green(), theme::tint_green()),
        ToolkitSubTab::DecoderDiff => (crate::i18n::t("编解码与 Diff"), "CyberChef", theme::sys_green(), theme::tint_green()),
    }
}

fn render_toolkit_hub(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let ports_cnt = app.listening_ports.len();
    let ifaces_cnt = app.net_interfaces.len();
    let conflict_cnt = app.conflict_checks.iter().filter(|c| !c.ok).count();
    let lan_cnt = app.lan_devices.len();
    let scan_open = app.scan_results.iter().filter(|r| r.open).count();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Hero Launchpad Banner with 1-click Geek Scenario Shortcuts
        .child(
            div()
                .p_4()
                .rounded_2xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(icon(IconKind::Toolkit, 18.0, theme::sys_blue()))
                                        .child(
                                            div()
                                                .text_base()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(crate::i18n::t("极客网络瑞士军刀 · 工作台")),
                                        )
                                        .child(pill_badge("11 Native Tools", theme::sys_blue(), theme::tint_blue())),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(crate::i18n::t("对标 Kali Linux 常用网络诊断、扫描、压测与协议调试利器，零命令行原生交互")),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_1p5()
                                .child(button_primary(
                                    "hub-qa-radar",
                                    crate::i18n::t("体检本机冲突"),
                                    cx.listener(|this, _, _, cx| {
                                        this.toolkit_sub_tab = ToolkitSubTab::Radar;
                                        this.refresh_network_radar();
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "hub-qa-exitlab",
                                    crate::i18n::t("全链路出口测速"),
                                    cx.listener(|this, _, _, cx| {
                                        this.active_tab = ActiveTab::ExitLab;
                                        this.run_full_exit_check();
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "hub-qa-scan",
                                    crate::i18n::t("快扫本机常用端口"),
                                    cx.listener(|this, _, _, cx| {
                                        this.toolkit_sub_tab = ToolkitSubTab::ScanPath;
                                        this.scan_host_input.update(cx, |tf, cx| tf.set_value("127.0.0.1", cx));
                                        this.scan_ports_input.update(cx, |tf, cx| tf.set_value("22,80,443,3306,5432,6379,7890,8080,9090,18888", cx));
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "hub-qa-tls",
                                    crate::i18n::t("查 Cloudflare TLS"),
                                    cx.listener(|this, _, _, cx| {
                                        this.toolkit_sub_tab = ToolkitSubTab::DnsTls;
                                        this.tls_host_input.update(cx, |tf, cx| tf.set_value("1.1.1.1:443", cx));
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        )
        // Category 1: 网络诊断与质量
        .child(hub_category_section(
            crate::i18n::t("网络诊断与质量"),
            crate::i18n::t("实时掌握本机网络栈、链路丢包抖动与加密 DNS/TLS 健康度"),
            vec![
                hub_card(
                    "hub-c-radar",
                    IconKind::Activity,
                    crate::i18n::t("端口与路由雷达"),
                    "ss / lsof",
                    crate::i18n::t("TUN 冲突体检、监听端口进程归属、一键终止冲突与路由表"),
                    if ports_cnt > 0 {
                        crate::i18n::t2("{0} 端口 · {1} 网卡", &(ports_cnt), &(ifaces_cnt))
                    } else if conflict_cnt > 0 {
                        crate::i18n::t1("{0} 警告", &(conflict_cnt))
                    } else {
                        crate::i18n::t("点击扫描").into()
                    },
                    theme::sys_blue(),
                    theme::tint_blue(),
                    ToolkitSubTab::Radar,
                    cx,
                ),
                hub_card(
                    "hub-c-mtr",
                    IconKind::Zap,
                    crate::i18n::t("MTR 质量与抖动"),
                    "mtr / ping",
                    crate::i18n::t("多轮 TCP 探测 Loss / Avg / Jitter，逐跳定位丢包与高延迟瓶颈"),
                    app.mtr_report
                        .as_ref()
                        .and_then(|r| r.avg_ms)
                        .map(|v| format!("{:.0} ms", v))
                        .unwrap_or_else(|| crate::i18n::t("就绪").into()),
                    theme::sys_blue(),
                    theme::tint_blue(),
                    ToolkitSubTab::MtrPing,
                    cx,
                ),
                hub_card(
                    "hub-c-dnstls",
                    IconKind::Dns,
                    crate::i18n::t("DNS 与 TLS 透视"),
                    "dig / openssl",
                    crate::i18n::t("多上游 DNS 解析对比防污染，检查 TLS 证书链、有效期与 ALPN"),
                    if app.tls_result.is_some() {
                        crate::i18n::t("已检测").into()
                    } else {
                        crate::i18n::t("就绪").into()
                    },
                    theme::sys_blue(),
                    theme::tint_blue(),
                    ToolkitSubTab::DnsTls,
                    cx,
                ),
            ],
        ))
        // Category 2: 安全扫描与发现
        .child(hub_category_section(
            crate::i18n::t("安全扫描与发现"),
            crate::i18n::t("资产探测、局域网设备扫描、远程唤醒与 IP / ASN 归属查询"),
            vec![
                hub_card(
                    "hub-c-scan",
                    IconKind::Shield,
                    crate::i18n::t("端口扫描与路径"),
                    "nmap / traceroute",
                    crate::i18n::t("高速并发 TCP 端口扫描、服务识别与逐跳 Traceroute 追踪"),
                    if scan_open > 0 {
                        crate::i18n::t1("{0} 开放", &(scan_open))
                    } else {
                        crate::i18n::t("就绪").into()
                    },
                    theme::sys_amber(),
                    theme::tint_amber(),
                    ToolkitSubTab::ScanPath,
                    cx,
                ),
                hub_card(
                    "hub-c-lan",
                    IconKind::Apps,
                    crate::i18n::t("局域网设备与唤醒"),
                    "arp-scan / wol",
                    crate::i18n::t("ARP 发现局域网活跃设备、MAC 厂商识别与一键 Wake-on-LAN 唤醒"),
                    if lan_cnt > 0 {
                        crate::i18n::t1("{0} 台设备", &(lan_cnt))
                    } else {
                        crate::i18n::t("待扫描").into()
                    },
                    theme::sys_amber(),
                    theme::tint_amber(),
                    ToolkitSubTab::LanWol,
                    cx,
                ),
                hub_card(
                    "hub-c-cidr",
                    IconKind::Rules,
                    crate::i18n::t("CIDR 与 RDAP"),
                    "ipcalc / whois",
                    crate::i18n::t("IPv4/IPv6 子网计算、归属判定及域名/IP 实时 RDAP 情报查询"),
                    crate::i18n::t("离线+在线").into(),
                    theme::sys_amber(),
                    theme::tint_amber(),
                    ToolkitSubTab::CidrRdap,
                    cx,
                ),
            ],
        ))
        // Category 3: 协议调试与压测
        .child(hub_category_section(
            crate::i18n::t("协议调试与压测"),
            crate::i18n::t("从 HTTP 耗时瀑布到并发压测、WebSocket/SSE 与裸 TCP/UDP 发包"),
            vec![
                hub_card(
                    "hub-c-bench",
                    IconKind::Capture,
                    crate::i18n::t("HTTP 瀑布与压测"),
                    "httpstat / wrk",
                    crate::i18n::t("拆解 DNS/TCP/TLS/TTFB 耗时、安全头评分及并发 QPS/P99 压测"),
                    app.bench_report
                        .as_ref()
                        .and_then(|r| r.as_ref().ok())
                        .map(|b| format!("{:.0} QPS", b.qps))
                        .unwrap_or_else(|| crate::i18n::t("就绪").into()),
                    theme::sys_indigo(),
                    theme::tint_indigo(),
                    ToolkitSubTab::HttpBench,
                    cx,
                ),
                hub_card(
                    "hub-c-ws",
                    IconKind::Modules,
                    crate::i18n::t("WS / SSE 调试台"),
                    "websocat",
                    crate::i18n::t("双向收发 WebSocket 文本/JSON/Ping 帧，或订阅 AI SSE 流式响应"),
                    if app.ws_handle.is_some() || app.sse_handle.is_some() {
                        crate::i18n::t("已连接").into()
                    } else {
                        crate::i18n::t("待连接").into()
                    },
                    theme::sys_indigo(),
                    theme::tint_indigo(),
                    ToolkitSubTab::WsSse,
                    cx,
                ),
                hub_card(
                    "hub-c-sock",
                    IconKind::Toolkit,
                    crate::i18n::t("Socket 与端口转发"),
                    "nc / socat",
                    crate::i18n::t("自定义 TCP/UDP 文本/Hex 发包及本地端口转发（支持走代理隧道）"),
                    if !app.active_forwards.is_empty() {
                        crate::i18n::t1("{0} 转发中", &(app.active_forwards.len()))
                    } else {
                        crate::i18n::t("就绪").into()
                    },
                    theme::sys_indigo(),
                    theme::tint_indigo(),
                    ToolkitSubTab::SocketFwd,
                    cx,
                ),
            ],
        ))
        // Category 4: 开发服务与工具
        .child(hub_category_section(
            crate::i18n::t("开发服务与工具"),
            crate::i18n::t("本地 Mock Webhook、静态文件共享与高频极客编解码/Diff 对比"),
            vec![
                hub_card(
                    "hub-c-srv",
                    IconKind::Overview,
                    crate::i18n::t("Webhook 与文件服"),
                    "http.server",
                    crate::i18n::t("一键启动本地 Mock Webhook 抓回调请求或局域网静态文件服务器"),
                    if app.local_srv_handle.is_some() {
                        crate::i18n::t("运行中").into()
                    } else {
                        crate::i18n::t("已停止").into()
                    },
                    theme::sys_green(),
                    theme::tint_green(),
                    ToolkitSubTab::LocalSrv,
                    cx,
                ),
                hub_card(
                    "hub-c-dec",
                    IconKind::Copy,
                    crate::i18n::t("编解码与文本 Diff"),
                    "CyberChef",
                    crate::i18n::t("Base64/URL/Hex/JWT/Hash 互转与抓包响应逐行精准 Diff 对比"),
                    crate::i18n::t("本地秒开").into(),
                    theme::sys_green(),
                    theme::tint_green(),
                    ToolkitSubTab::DecoderDiff,
                    cx,
                ),
            ],
        ))
}

fn hub_category_section(
    title: &'static str,
    desc: &'static str,
    mut cards: Vec<gpui::AnyElement>,
) -> impl IntoElement {
    while cards.len() < 3 {
        cards.push(div().flex_1().min_w_0().into_any_element());
    }
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .px_1()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(title),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(desc),
                ),
        )
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .items_stretch()
                .gap_3()
                .children(cards),
        )
}

#[allow(clippy::too_many_arguments)]
fn hub_card(
    id: &'static str,
    ico: IconKind,
    title: &'static str,
    kali_tag: &'static str,
    desc: &'static str,
    status: String,
    accent: gpui::Rgba,
    tint: gpui::Rgba,
    target: ToolkitSubTab,
    cx: &mut Context<NetPrismApp>,
) -> gpui::AnyElement {
    div()
        .id(id)
        .flex_1()
        .min_w_0()
        .p_3p5()
        .rounded_2xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .hover(|s| s.bg(theme::bg_row_hover()).border_color(accent))
        .cursor_pointer()
        .flex()
        .flex_col()
        .justify_between()
        .gap_2p5()
        .overflow_hidden()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.toolkit_sub_tab = target;
            if target == ToolkitSubTab::Radar
                && this.listening_ports.is_empty()
                && !this.radar_loading
            {
                this.refresh_network_radar();
            }
            cx.notify();
        }))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .min_w_0()
                        .child(
                            div()
                                .w(px(30.0))
                                .h(px(30.0))
                                .flex_shrink_0()
                                .rounded_lg()
                                .bg(tint)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(icon(ico, 15.0, accent)),
                        )
                        .child(
                            div()
                                .truncate()
                                .whitespace_nowrap()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(title),
                        ),
                )
                .child(pill_badge(kali_tag, accent, tint)),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::text_secondary())
                .child(desc),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .truncate()
                        .font_family(mono_font())
                        .text_color(theme::text_tertiary())
                        .child(status),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_color(accent)
                        .child(crate::i18n::t("打开 →")),
                ),
        )
        .into_any_element()
}

// =========================================================================
// 1. Local Ports, Interfaces, Routing Table & TUN Conflict Shield
// =========================================================================

fn render_radar_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let checks = app.conflict_checks.clone();
    let ports = app.listening_ports.clone();
    let ifaces = app.net_interfaces.clone();
    let warn_cnt = checks.iter().filter(|c| !c.ok).count();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // 4-KPI Health Summary Strip
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .gap_3()
                .child(radar_kpi(crate::i18n::t("活跃网卡"), ifaces.len().to_string(), theme::sys_blue()))
                .child(radar_kpi(crate::i18n::t("监听端口"), ports.len().to_string(), theme::sys_teal()))
                .child(radar_kpi(
                    crate::i18n::t("潜在冲突"),
                    warn_cnt.to_string(),
                    if warn_cnt > 0 { theme::sys_amber() } else { theme::sys_green() },
                ))
                .child(radar_kpi(
                    "CA / Helper",
                    format!(
                        "{} / {}",
                        if app.ca_trusted { "✓" } else { "!" },
                        if app.daemon_installed { "✓" } else { "!" }
                    ),
                    if app.ca_trusted && app.daemon_installed {
                        theme::sys_green()
                    } else {
                        theme::sys_amber()
                    },
                )),
        )
        // Conflict & Health Shield
        .child(inset_group(
            crate::i18n::t("TUN / VPN 冲突自检护盾"),
            Some(crate::i18n::t("一键排查活跃 utun 网卡冲突、端口占用、Helper 与 CA 信任状态").into()),
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px_3p5()
                        .py_2p5()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_secondary())
                                .child(if checks.is_empty() {
                                    crate::i18n::t("点击右侧按钮立即执行本机网络环境体检")
                                } else {
                                    crate::i18n::t("已扫描虚拟网卡、核心端口、Helper 与证书状态")
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .child(button_subtle(
                                    "btn-copy-term-env-radar",
                                    crate::i18n::t("复制终端代理变量"),
                                    cx.listener(|this, _, _, cx| {
                                        this.copy_terminal_proxy_env(cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_primary(
                                    "btn-refresh-radar",
                                    if app.radar_loading { crate::i18n::t("扫描中...") } else { crate::i18n::t("刷新雷达") },
                                    cx.listener(|this, _, _, cx| {
                                        this.refresh_network_radar();
                                        cx.notify();
                                    }),
                                )),
                        ),
                )
                .children(checks.into_iter().map(|c| {
                    setting_row(
                        c.title,
                        Some(c.detail.into()),
                        pill_badge(
                            c.status,
                            if c.ok { theme::sys_green() } else { theme::sys_amber() },
                            if c.ok { theme::tint_green() } else { theme::tint_amber() },
                        ),
                        true,
                    )
                })),
        ))
        // Listening Ports Table
        .child(inset_group(
            crate::i18n::t1("本机监听端口与进程 (lsof / ss) · {0}", &(ports.len())),
            Some(crate::i18n::t("一眼看清每个监听端口的归属进程与 PID，支持一键终止冲突进程").into()),
            if ports.is_empty() {
                div()
                    .p_4()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无扫描结果，请点击上方「刷新雷达」。"))
                    .into_any_element()
            } else {
                div()
                    .id("radar-ports-scroll")
                    .max_h(px(280.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .children(ports.into_iter().take(80).enumerate().map(|(idx, lp)| {
                        let pid = lp.pid;
                        div()
                            .px_3p5()
                            .py_2()
                            .border_t_1()
                            .border_color(theme::border_subtle())
                            .hover(|s| s.bg(theme::bg_row_hover()))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .w(px(64.0))
                                            .font_family(mono_font())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_sm()
                                            .text_color(theme::sys_blue())
                                            .child(format!(":{}", lp.port)),
                                    )
                                    .child(pill_badge(
                                        lp.protocol,
                                        theme::text_secondary(),
                                        theme::bg_pill(),
                                    ))
                                    .child(
                                        div()
                                            .w(px(170.0))
                                            .truncate()
                                            .text_sm()
                                            .text_color(theme::text_primary())
                                            .child(lp.process),
                                    )
                                    .child(
                                        div()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(format!("PID {} · {}", lp.pid, lp.bind_addr)),
                                    ),
                            )
                            .child(button_danger_ghost(
                                SharedString::from(format!("kill-pid-{}-{}-{}", lp.pid, lp.port, idx)),
                                crate::i18n::t("结束进程"),
                                cx.listener(move |this, _, _, cx| {
                                    this.kill_listening_pid(pid);
                                    cx.notify();
                                }),
                            ))
                    }))
                    .into_any_element()
            },
        ))
        // Interfaces + Routing Table
        .child(inset_group(
            crate::i18n::t1("网络接口与内核路由表 ({0})", &(ifaces.len())),
            Some(crate::i18n::t("查看物理网卡、utun 虚拟网卡 IP 及 IPv4 默认路由").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .children(ifaces.into_iter().map(|i| {
                            let label = if !i.ipv4.is_empty() {
                                format!("{} · {}", i.name, i.ipv4)
                            } else {
                                format!("{} ({})", i.name, i.status)
                            };
                            pill_badge(
                                label,
                                if i.is_tun { theme::sys_indigo() } else { theme::text_primary() },
                                if i.is_tun { theme::tint_indigo() } else { theme::bg_pill() },
                            )
                        })),
                )
                .child(if app.routing_table.is_empty() {
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("点击「刷新雷达」读取内核路由表。"))
                        .into_any_element()
                } else {
                    div()
                        .id("radar-rt-scroll")
                        .max_h(px(210.0))
                        .overflow_y_scroll()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .font_family(mono_font())
                        .text_xs()
                        .text_color(theme::text_secondary())
                        .child(app.routing_table.clone())
                        .into_any_element()
                }),
        ))
}

// =========================================================================
// 2. Multi-Source Parallel DNS Lab & TLS Deep Inspector
// =========================================================================

fn render_dns_tls_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cur_rt = app.dns_lab_type.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("多源并行 DNS 实验室 (dig / 防污染对比)"),
            Some(crate::i18n::t("同时对比 OS 解析器、本地 DNS、Cloudflare (1.1.1.1) 与 Google (8.8.8.8)").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().child(app.dns_lab_domain_input.clone()))
                        .child(button_primary(
                            "btn-run-dns-lab",
                            if app.dns_lab_running { crate::i18n::t("查询中...") } else { crate::i18n::t("并行对比查询") },
                            cx.listener(|this, _, _, cx| {
                                this.run_dns_lab_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1p5()
                        .children(["A", "AAAA", "CNAME", "MX", "TXT", "NS"].into_iter().map(|rt| {
                            let active = cur_rt == rt;
                            chip_btn(
                                SharedString::from(format!("dns-rt-{}", rt)),
                                rt,
                                active,
                                cx.listener(move |this, _, _, cx| {
                                    this.dns_lab_type = rt.to_string();
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .child(match &app.dns_lab_report {
                    None => div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("输入域名并选择记录类型后点击「并行对比查询」。"))
                        .into_any_element(),
                    Some(rep) => div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .children(rep.mismatch_warning.iter().map(|w| {
                            div()
                                .p_2p5()
                                .rounded_lg()
                                .bg(theme::tint_amber())
                                .border_1()
                                .border_color(theme::sys_amber())
                                .text_xs()
                                .text_color(theme::sys_amber())
                                .child(format!("⚠ {}", w))
                        }))
                        .children(rep.results.iter().map(|r| {
                            let ok = r.error.is_none() && !r.answers.is_empty();
                            div()
                                .p_2p5()
                                .rounded_lg()
                                .bg(theme::bg_input())
                                .border_1()
                                .border_color(theme::border_subtle())
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(r.resolver.clone()),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap_1p5()
                                                .child(pill_badge(
                                                    r.rcode.clone(),
                                                    if ok { theme::sys_green() } else { theme::sys_amber() },
                                                    if ok { theme::tint_green() } else { theme::tint_amber() },
                                                ))
                                                .child(pill_badge(
                                                    format!("{} ms", r.latency_ms),
                                                    theme::text_secondary(),
                                                    theme::bg_pill(),
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_secondary())
                                        .child(if let Some(err) = &r.error {
                                            err.clone()
                                        } else if r.answers.is_empty() {
                                            crate::i18n::t("(无记录)").into()
                                        } else {
                                            r.answers.join("\n")
                                        }),
                                )
                        }))
                        .into_any_element(),
                }),
        ))
        // TLS / SSL Deep Inspector
        .child(inset_group(
            crate::i18n::t("TLS / SSL 证书与握手深度体检 (testssl)"),
            Some(crate::i18n::t("实时提取 TLS 版本、密码套件、ALPN、证书链、SAN 域名与有效期").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().child(app.tls_host_input.clone()))
                        .child(button_primary(
                            "btn-run-tls-inspect",
                            if app.tls_running { crate::i18n::t("检测中...") } else { crate::i18n::t("检查 TLS") },
                            cx.listener(|this, _, _, cx| {
                                this.run_tls_inspect_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(match &app.tls_result {
                    None => div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("输入如 github.com:443 后点击「检查 TLS」。"))
                        .into_any_element(),
                    Some(Err(e)) => div()
                        .p_3()
                        .rounded_lg()
                        .bg(theme::tint_red())
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("TLS 检测失败: {0}", &(e)))
                        .into_any_element(),
                    Some(Ok(info)) => div()
                        .p_3()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_2()
                                .child(pill_badge(
                                    info.protocol_version.clone(),
                                    theme::sys_green(),
                                    theme::tint_green(),
                                ))
                                .child(pill_badge(
                                    format!("ALPN: {}", info.alpn),
                                    theme::sys_blue(),
                                    theme::tint_blue(),
                                ))
                                .child(pill_badge(
                                    crate::i18n::t1("握手 {0} ms", &(info.handshake_ms)),
                                    theme::text_secondary(),
                                    theme::bg_pill(),
                                ))
                                .child(pill_badge(
                                    if info.is_trusted { crate::i18n::t("系统受信任") } else { crate::i18n::t("未受信任") },
                                    if info.is_trusted { theme::sys_green() } else { theme::sys_amber() },
                                    if info.is_trusted { theme::tint_green() } else { theme::tint_amber() },
                                )),
                        )
                        .child(kv_info(crate::i18n::t("密码套件"), &info.cipher_suite))
                        .child(kv_info("Subject CN", &info.subject_cn))
                        .child(kv_info(crate::i18n::t("签发机构"), &info.issuer))
                        .child(kv_info(crate::i18n::t("证书链长度"), &crate::i18n::t1("{0} 张", &(info.chain_len))))
                        .child(kv_info(crate::i18n::t("生效时间"), &info.not_before))
                        .child(kv_info(crate::i18n::t("过期时间"), &info.not_after))
                        .child(kv_info(
                            crate::i18n::t("SAN 域名"),
                            &if info.san_dns.is_empty() {
                                "-".into()
                            } else {
                                info.san_dns.join(", ")
                            },
                        ))
                        .children(info.warning.iter().map(|w| {
                            div()
                                .text_xs()
                                .text_color(theme::sys_amber())
                                .child(format!("⚠ {}", w))
                        }))
                        .into_any_element(),
                }),
        ))
}

// =========================================================================
// 3. TCP Port & Service Banner Scanner + Traceroute
// =========================================================================

fn render_scan_path_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("并发端口与服务指纹探测 (Nmap-Style Audit)"),
            Some(crate::i18n::t("仅用于本机或您授权测试的服务自查，自动读取 SSH/HTTP/DB 服务 Banner").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().w(px(210.0)).child(app.scan_host_input.clone()))
                        .child(div().flex_1().child(app.scan_ports_input.clone()))
                        .child(button_primary(
                            "btn-run-scan",
                            if app.scan_running { crate::i18n::t("探测中...") } else { crate::i18n::t("开始探测") },
                            cx.listener(|this, _, _, cx| {
                                this.run_port_scan_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_1p5()
                        .child(preset_ports_btn("pp-dev", crate::i18n::t("开发常用"), "22,80,443,3000,5000,7890,8000,8080,8443,9090,18888", cx))
                        .child(preset_ports_btn("pp-db", crate::i18n::t("数据库与缓存"), "1433,3306,5432,6379,9200,27017", cx))
                        .child(preset_ports_btn("pp-ops", crate::i18n::t("远程运维"), "21,22,23,25,53,445,3389,5900,6443", cx)),
                )
                .child(if app.scan_results.is_empty() {
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("暂无开放端口结果。"))
                        .into_any_element()
                } else {
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .children(app.scan_results.iter().map(|r| {
                            div()
                                .px_3()
                                .py_2()
                                .rounded_lg()
                                .bg(theme::bg_input())
                                .border_1()
                                .border_color(theme::border_subtle())
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2p5()
                                        .child(
                                            div()
                                                .w(px(64.0))
                                                .font_family(mono_font())
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_sm()
                                                .text_color(theme::sys_green())
                                                .child(format!(":{}", r.port)),
                                        )
                                        .child(pill_badge(
                                            r.service.clone(),
                                            theme::sys_blue(),
                                            theme::tint_blue(),
                                        ))
                                        .child(
                                            div()
                                                .font_family(mono_font())
                                                .text_xs()
                                                .text_color(theme::text_secondary())
                                                .child(if r.banner.is_empty() {
                                                    crate::i18n::t("(无 Banner 回显)").into()
                                                } else {
                                                    r.banner.clone()
                                                }),
                                        ),
                                )
                                .child(pill_badge(
                                    format!("{} ms", r.latency_ms),
                                    theme::text_secondary(),
                                    theme::bg_pill(),
                                ))
                        }))
                        .into_any_element()
                }),
        ))
        .child(inset_group(
            crate::i18n::t("逐跳路由追踪 (Traceroute)"),
            Some(crate::i18n::t("查看数据包经过的每一跳路由器与延迟").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().flex_1().child(app.trace_host_input.clone()))
                        .child(button_primary(
                            "btn-run-trace",
                            if app.trace_running { crate::i18n::t("追踪中...") } else { crate::i18n::t("开始追踪") },
                            cx.listener(|this, _, _, cx| {
                                this.run_traceroute_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .font_family(mono_font())
                        .text_xs()
                        .text_color(theme::text_secondary())
                        .child(if app.trace_output.is_empty() {
                            crate::i18n::t("输入目标 IP 或域名后点击「开始追踪」。").into()
                        } else {
                            app.trace_output.clone()
                        }),
                ),
        ))
}

// =========================================================================
// 4. Raw Socket Client (nc) & Local TCP Port Forwarder
// =========================================================================

fn render_socket_fwd_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cur_proto = app.sock_proto.clone();
    let forwards = app.active_forwards.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("Raw Socket 调试终端 (Netcat / Socat)"),
            Some(crate::i18n::t("向任意 TCP / UDP / TLS 端口发送 Text 或 Hex 原始报文并查看回包").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .children(["TCP", "UDP", "TLS"].into_iter().map(|p| {
                            let active = cur_proto == p;
                            chip_btn(
                                SharedString::from(format!("sock-p-{}", p)),
                                p,
                                active,
                                cx.listener(move |this, _, _, cx| {
                                    this.sock_proto = p.to_string();
                                    cx.notify();
                                }),
                            )
                        }))
                        .child(div().flex_1().child(app.sock_host_input.clone()))
                        .child(div().w(px(90.0)).child(app.sock_port_input.clone()))
                        .child(button_subtle(
                            "btn-sock-hex-toggle",
                            if app.sock_hex_mode { crate::i18n::t("Hex 模式") } else { crate::i18n::t("Text 模式") },
                            cx.listener(|this, _, _, cx| {
                                this.sock_hex_mode = !this.sock_hex_mode;
                                cx.notify();
                            }),
                        ))
                        .child(button_primary(
                            "btn-sock-send",
                            if app.sock_running { crate::i18n::t("通信中...") } else { crate::i18n::t("发送") },
                            cx.listener(|this, _, _, cx| {
                                this.run_raw_socket_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(app.sock_payload_input.clone())
                .child(
                    div()
                        .id("sock-output-scroll")
                        .max_h(px(210.0))
                        .overflow_y_scroll()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .font_family(mono_font())
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(if app.sock_output.is_empty() {
                            crate::i18n::t("回包内容 (Text + Hex) 将在此显示。").into()
                        } else {
                            app.sock_output.clone()
                        }),
                ),
        ))
        .child(inset_group(
            crate::i18n::t1("本地 TCP 端口转发器 (免 ssh -L) · {0}", &(forwards.len())),
            Some(crate::i18n::t("将本地端口映射到远端地址，可选择经 NetPrism 当前代理端口转发").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(130.0)).child(app.fwd_local_input.clone()))
                        .child(div().flex_1().child(app.fwd_remote_input.clone()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_secondary())
                                        .child(crate::i18n::t("经代理")),
                                )
                                .child(toggle_switch(
                                    "sw-fwd-proxy",
                                    app.fwd_via_proxy,
                                    cx.listener(|this, _, _, cx| {
                                        this.fwd_via_proxy = !this.fwd_via_proxy;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_primary(
                            "btn-fwd-add",
                            crate::i18n::t("启动转发"),
                            cx.listener(|this, _, _, cx| {
                                this.add_port_forward(cx);
                                cx.notify();
                            }),
                        )),
                )
                .children(forwards.into_iter().map(|f| {
                    let fid = f.id.clone();
                    div()
                        .px_3()
                        .py_2()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(format!(
                                            "127.0.0.1:{} → {}:{}",
                                            f.local_port, f.remote_host, f.remote_port
                                        )),
                                )
                                .child(pill_badge(
                                    if f.via_proxy { crate::i18n::t("经代理") } else { crate::i18n::t("直连") },
                                    if f.via_proxy { theme::sys_blue() } else { theme::sys_green() },
                                    if f.via_proxy { theme::tint_blue() } else { theme::tint_green() },
                                ))
                                .child(pill_badge(
                                    crate::i18n::t2("{0} 连接 · {1}", &(f.active_conns), &(format_bytes(f.total_bytes))),
                                    theme::text_secondary(),
                                    theme::bg_pill(),
                                )),
                        )
                        .child(button_danger_ghost(
                            SharedString::from(format!("stop-{}", f.id)),
                            crate::i18n::t("停止"),
                            cx.listener(move |this, _, _, cx| {
                                this.stop_port_forward(&fid);
                                cx.notify();
                            }),
                        ))
                })),
        ))
}

// =========================================================================
// 5. CyberChef / Burp Decoder & Line-by-Line Diff Comparer
// =========================================================================

fn render_decoder_diff_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cur_mode = app.decoder_mode.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("极客编解码与哈希 (Decoder)"),
            Some(crate::i18n::t("纯本地毫秒级转换：Base64 / URL / Hex / JWT / JSON / SHA-256 / MD5").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(app.decoder_input.clone())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_1p5()
                        .children(
                            [
                                ("b64_decode", crate::i18n::t("Base64 解码")),
                                ("b64_encode", crate::i18n::t("Base64 编码")),
                                ("url_decode", crate::i18n::t("URL 解码")),
                                ("url_encode", crate::i18n::t("URL 编码")),
                                ("jwt_decode", crate::i18n::t("JWT 解析")),
                                ("hex_decode", crate::i18n::t("Hex 解码")),
                                ("hex_encode", crate::i18n::t("Hex 编码")),
                                ("json_pretty", crate::i18n::t("JSON 美化")),
                                ("sha256", "SHA-256"),
                                ("md5", "MD5"),
                            ]
                            .into_iter()
                            .map(|(mode, label)| {
                                let active = cur_mode == mode;
                                chip_btn(
                                    SharedString::from(format!("dec-{}", mode)),
                                    label,
                                    active,
                                    cx.listener(move |this, _, _, cx| {
                                        this.run_decoder(mode, cx);
                                        cx.notify();
                                    }),
                                )
                            }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_start()
                        .justify_between()
                        .gap_2()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .child(
                            div()
                                .flex_1()
                                .font_family(mono_font())
                                .text_xs()
                                .text_color(theme::text_primary())
                                .child(if app.decoder_output.is_empty() {
                                    crate::i18n::t("转换结果将在此显示。").into()
                                } else {
                                    app.decoder_output.clone()
                                }),
                        )
                        .child(button_subtle(
                            "btn-dec-copy",
                            crate::i18n::t("复制"),
                            cx.listener(|this, _, _, cx| {
                                let out = this.decoder_output.clone();
                                if !out.is_empty() {
                                    this.copy_text(out, crate::i18n::t("转换结果"), cx);
                                }
                                cx.notify();
                            }),
                        )),
                ),
        ))
        .child(inset_group(
            crate::i18n::t("文本逐行 Diff 对比器 (Comparer)"),
            Some(crate::i18n::t("高亮展示两段响应体或配置之间的新增 / 删除行").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().flex_1().child(app.diff_left_input.clone()))
                        .child(div().flex_1().child(app.diff_right_input.clone()))
                        .child(button_primary(
                            "btn-run-diff",
                            crate::i18n::t("对比差异"),
                            cx.listener(|this, _, _, cx| {
                                this.run_line_diff(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(if app.diff_lines.is_empty() {
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("输入左右文本并点击「对比差异」。"))
                        .into_any_element()
                } else {
                    div()
                        .id("diff-lines-scroll")
                        .max_h(px(220.0))
                        .overflow_y_scroll()
                        .rounded_lg()
                        .border_1()
                        .border_color(theme::border_subtle())
                        .flex()
                        .flex_col()
                        .children(app.diff_lines.iter().map(|l| {
                            let (bg, fg) = match l.kind {
                                '+' => (theme::tint_green(), theme::sys_green()),
                                '-' => (theme::tint_red(), theme::sys_red()),
                                _ => (theme::bg_input(), theme::text_secondary()),
                            };
                            div()
                                .px_2p5()
                                .py_0p5()
                                .bg(bg)
                                .font_family(mono_font())
                                .text_xs()
                                .text_color(fg)
                                .child(format!("{} {}", l.kind, l.text))
                        }))
                        .into_any_element()
                }),
        ))
}

fn seg_tab(
    id: impl Into<SharedString>,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .px_2p5()
        .py_1()
        .rounded_md()
        .bg(if active {
            theme::bg_segmented_active()
        } else {
            theme::bg_segmented_track()
        })
        .text_xs()
        .font_weight(if active {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_color(if active {
            theme::text_primary()
        } else {
            theme::text_secondary()
        })
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
}

fn chip_btn(
    id: SharedString,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_2p5()
        .py_1()
        .rounded_md()
        .bg(if active {
            theme::sys_blue()
        } else {
            theme::bg_pill()
        })
        .text_xs()
        .font_weight(if active {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_color(if active {
            theme::text_on_accent()
        } else {
            theme::text_secondary()
        })
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
}

fn preset_ports_btn(
    id: &'static str,
    label: &'static str,
    ports: &'static str,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    button_subtle(
        id,
        label,
        cx.listener(move |this, _, _, cx| {
            this.scan_ports_input
                .update(cx, |tf, cx| tf.set_value(ports, cx));
            cx.notify();
        }),
    )
}

fn kv_info(k: &str, v: &str) -> impl IntoElement {
    div()
        .flex()
        .flex_row()
        .gap_2()
        .text_xs()
        .min_w_0()
        .overflow_hidden()
        .child(
            div()
                .w(px(90.0))
                .flex_shrink_0()
                .whitespace_nowrap()
                .truncate()
                .text_color(theme::text_tertiary())
                .child(k.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .font_family(mono_font())
                .text_color(theme::text_primary())
                .child(v.to_string()),
        )
}

fn radar_kpi(label: &'static str, value: String, color: gpui::Rgba) -> impl IntoElement {
    div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .p_3()
        .rounded_xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(label),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(value),
        )
}
