use crate::charts::throughput_chart;
use crate::clash_api::{format_bytes, format_rate};
use crate::components::{
    button_subtle, control_center_tile, inset_group, mono_font, outbound_selector_pill,
    pill_badge, toggle_switch,
};
use crate::icons::IconKind;
use crate::state::{ActiveTab, ActivitySubTab, NetPrismApp, PickerTarget};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, relative,
};
use netprism_core::{InboundMode, ProxyMode};
use std::collections::HashMap;

pub fn render_overview(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let proxy_on = app.config.proxy_enabled;
    let mode = app.config.mode;
    let tun_configured = matches!(
        app.config.inbound_mode,
        InboundMode::Tun | InboundMode::Mixed
    );
    let tun_on = proxy_on && tun_configured;
    let sys_proxy_on = app.system_proxy_applied;
    let mitm_on = app.mitm_handle.is_some();
    let rewrite_on = app.config.rewrite_enabled;
    let rewrite_active = rewrite_on && mitm_on;
    let fake_ip_on = app.config.dns.fake_ip_enabled;
    let bypass_sniff_on = app.config.tun.bypass_sniff_server_first;
    let samples = app.traffic_history.snapshot();
    let active_conns = app.active_connections.len();

    let latency_map: HashMap<String, Option<u32>> = app
        .config
        .nodes
        .iter()
        .map(|n| (n.tag.clone(), n.latency_ms))
        .collect();
    let groups = app.config.policy_groups.clone();

    let singbox_status = app
        .singbox_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| crate::i18n::t("未检测到 sing-box 内核").into());

    let preview_text: String = app
        .compiled_json
        .lines()
        .take(36)
        .collect::<Vec<_>>()
        .join("\n");

        let user_node_count = app
        .config
        .nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.protocol,
                netprism_core::ProxyProtocol::Direct | netprism_core::ProxyProtocol::Block
            ) && app.config.is_node_source_enabled(n)
        })
        .count();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Row 1: Balanced Bento Grid (Telemetry & Mode / 2×2 Control Center — zero horizontal overflow)
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .items_stretch()
                .gap_4()
                // Left: Live Telemetry & Outbound Mode Card
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .p_4()
                        .rounded_2xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .w(px(9.0))
                                                .h(px(9.0))
                                                .rounded_full()
                                                .bg(if proxy_on {
                                                    theme::sys_green()
                                                } else {
                                                    theme::text_tertiary()
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(if proxy_on {
                                                    crate::i18n::t("代理核心运行中")
                                                } else {
                                                    crate::i18n::t("NetPrism 已就绪")
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(outbound_selector_pill(
                                            "hero-default-out",
                                            crate::i18n::t1("默认出站: {0}", &(app.config.default_outbound)),
                                            theme::text_primary(),
                                            cx.listener(|this, _, window, cx| {
                                                this.open_picker(
                                                    PickerTarget::DefaultOutbound,
                                                    window,
                                                    cx,
                                                );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(toggle_switch(
                                            "ov-hero-power",
                                            proxy_on,
                                            cx.listener(|this, _, _, cx| {
                                                this.toggle_proxy();
                                                cx.notify();
                                            }),
                                        )),
                                ),
                        )
                        // Big Tabular Telemetry Strip
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_end()
                                .gap_6()
                                .child(speed_stat(crate::i18n::t("下行速率"), format_rate(app.down_speed_bps), theme::sys_blue()))
                                .child(speed_stat(crate::i18n::t("上行速率"), format_rate(app.up_speed_bps), theme::sys_green()))
                                .child(speed_stat(
                                    crate::i18n::t("活动连接"),
                                    active_conns.to_string(),
                                    theme::text_primary(),
                                ))
                                .child(speed_stat(
                                    crate::i18n::t("本次累计"),
                                    format!(
                                        "↓{}",
                                        format_bytes(app.total_down_bytes)
                                    ),
                                    theme::sys_indigo(),
                                )),
                        )
                        // Live Dual-Area Waveform Chart
                        .child(throughput_chart(samples, 108.0))
                        // Outbound Mode Segmented Control (Direct / Rule / Global)
                        .child(
                            div()
                                .p(px(3.0))
                                .rounded_lg()
                                .bg(theme::bg_segmented_track())
                                .border_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(ov_mode_seg("ov-m-direct", crate::i18n::t("直接连接"), ProxyMode::Direct, mode, cx))
                                .child(ov_mode_seg("ov-m-rule", crate::i18n::t("规则模式"), ProxyMode::Rule, mode, cx))
                                .child(ov_mode_seg("ov-m-global", crate::i18n::t("全局代理"), ProxyMode::Global, mode, cx)),
                        ),
                )
                // Right: 2×2 Surge 5 Control Center Grid
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_row()
                                .gap_3()
                                .child(control_center_tile(
                                    "ov-tile-sys",
                                    IconKind::Dns,
                                    crate::i18n::t("系统代理"),
                                    crate::i18n::t1("混合端口 :{0}", &(app.config.mixed_port)),
                                    sys_proxy_on,
                                    theme::sys_blue(),
                                    theme::tint_blue(),
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_system_proxy_os();
                                        cx.notify();
                                    }),
                                ))
                                .child(control_center_tile(
                                    "ov-tile-tun",
                                    IconKind::Zap,
                                    crate::i18n::t("增强模式 (TUN)"),
                                    if tun_on {
                                        crate::i18n::t("零死锁虚拟网卡接管")
                                    } else if tun_configured {
                                        crate::i18n::t("待机 · 核心未运行")
                                    } else {
                                        crate::i18n::t("待机 · 点击启用")
                                    },
                                    tun_on,
                                    theme::sys_green(),
                                    theme::tint_green(),
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_tun();
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_row()
                                .gap_3()
                                .child(control_center_tile(
                                    "ov-tile-mitm",
                                    IconKind::Capture,
                                    crate::i18n::t("MITM 抓包"),
                                    format!(
                                        ":{} · CA {}",
                                        app.config.mitm.listen_port,
                                        if app.ca_trusted { crate::i18n::t("已信任") } else { crate::i18n::t("待信任") }
                                    ),
                                    mitm_on,
                                    theme::sys_amber(),
                                    theme::tint_amber(),
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_mitm();
                                        cx.notify();
                                    }),
                                ))
                                .child(control_center_tile(
                                    "ov-tile-rw",
                                    IconKind::Modules,
                                    crate::i18n::t("Rewrite 改写"),
                                    if rewrite_active {
                                        crate::i18n::t1("{0} 条规则生效", &(app.config.rewrite_rules.iter().filter(|r| r.enabled).count()))
                                    } else if rewrite_on {
                                        crate::i18n::t("需开启 MITM 抓包").to_string()
                                    } else {
                                        crate::i18n::t("已关闭").to_string()
                                    },
                                    rewrite_active,
                                    theme::sys_indigo(),
                                    theme::tint_indigo(),
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_rewrite_global();
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        )
        // Row 2: Clean Core Policy Summary (ONLY Proxy & Auto — zero clutter!)
        .child(inset_group(
            crate::i18n::t("核心策略"),
            Some(crate::i18n::t1("{0} 个可用节点", &(user_node_count)).into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_2p5()
                .children(if user_node_count == 0 {
                    vec![
                        div()
                            .px_3()
                            .py_2p5()
                            .rounded_xl()
                            .bg(theme::bg_elevated())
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
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("尚未添加节点 — 支持拖拽本地配置文件或直接导入订阅")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .child(button_subtle(
                                        "ov-onboard-local",
                                        crate::i18n::t("导入本地文件"),
                                        cx.listener(|this, _, _, cx| {
                                            this.import_local_subscription_file();
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        "ov-onboard-clip",
                                        crate::i18n::t("从剪贴板导入"),
                                        cx.listener(|this, _, _, cx| {
                                            this.import_subscription_from_clipboard(cx);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        "ov-onboard-nodes",
                                        crate::i18n::t("前往节点管理"),
                                        cx.listener(|this, _, _, cx| {
                                            this.active_tab = ActiveTab::Nodes;
                                            cx.notify();
                                        }),
                                    )),
                            )
                            .into_any_element(),
                    ]
                } else {
                    groups
                        .into_iter()
                        .filter(|g| g.tag == "Proxy" || g.tag == "Auto")
                        .map(|grp| {
                            let gid = grp.id.clone();
                            let gid_pick = gid.clone();
                            let sel = grp.selected.clone();
                            let lat = latency_map.get(&sel).copied().flatten();
                            let is_auto = grp.tag == "Auto";
                            let sel_label = match lat {
                                Some(ms) => format!("{}  ·  {}ms", sel, ms),
                                None => sel.clone(),
                            };
                            div()
                                .px_3()
                                .py_2p5()
                                .rounded_xl()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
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
                                        .min_w_0()
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(if is_auto {
                                                    crate::i18n::t("自动测速 (Auto)")
                                                } else {
                                                    crate::i18n::t("节点选择 (Proxy)")
                                                }),
                                        )
                                        .child(pill_badge(
                                            sel_label,
                                            if is_auto { theme::sys_teal() } else { theme::sys_blue() },
                                            if is_auto { theme::tint_teal() } else { theme::tint_blue() },
                                        )),
                                )
                                .child(if is_auto {
                                    button_subtle(
                                        "ov-btn-quick-test",
                                        if app.testing_latency {
                                            crate::i18n::t("测速中...")
                                        } else {
                                            crate::i18n::t("一键测速")
                                        },
                                        cx.listener(|this, _, _, cx| {
                                            this.run_latency_test();
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                } else {
                                    button_subtle(
                                        SharedString::from(format!("ov-grp-pick-{}", gid)),
                                        crate::i18n::t("切换节点"),
                                        cx.listener(move |this, _, window, cx| {
                                            this.open_picker(
                                                PickerTarget::PolicyGroup(gid_pick.clone()),
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                })
                                .into_any_element()
                        })
                        .collect::<Vec<_>>()
                }),
        ))
        // Row 3: Clean 3-Card System Protection & Engine Strip
        .child(
            div()
                .flex()
                .flex_row()
                .gap_3()
                .child(compact_toggle_card(
                    "ov-c-ssh",
                    crate::i18n::t("SSH / Termius 防死锁"),
                    crate::i18n::t("服务端先发包协议免 Sniff"),
                    bypass_sniff_on,
                    theme::sys_green(),
                    cx.listener(|this, _, _, cx| {
                        this.toggle_tun_bypass_sniff();
                        cx.notify();
                    }),
                ))
                .child(compact_toggle_card(
                    "ov-c-fakeip",
                    crate::i18n::t("Fake-IP 极速解析"),
                    app.config.dns.fake_ip_inet4_range.clone(),
                    fake_ip_on,
                    theme::sys_blue(),
                    cx.listener(|this, _, _, cx| {
                        this.toggle_fake_ip();
                        cx.notify();
                    }),
                ))
                .child(
                    div()
                        .flex_1()
                        .p_3p5()
                        .rounded_2xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_primary())
                                        .child(crate::i18n::t("sing-box 核心")),
                                )
                                .child(pill_badge(
                                    if app.daemon_installed {
                                        crate::i18n::t("Helper 就绪")
                                    } else {
                                        crate::i18n::t("标准模式")
                                    },
                                    if app.daemon_installed {
                                        theme::sys_green()
                                    } else {
                                        theme::text_secondary()
                                    },
                                    if app.daemon_installed {
                                        theme::tint_green()
                                    } else {
                                        theme::bg_pill()
                                    },
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_1p5()
                                .child(button_subtle(
                                    "ov-btn-self-check",
                                    if app.self_check_running {
                                        crate::i18n::t("自检中...")
                                    } else {
                                        crate::i18n::t("全链路自检")
                                    },
                                    cx.listener(|this, _, _, cx| {
                                        this.run_proxy_self_check();
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "ov-btn-term-env",
                                    crate::i18n::t("终端代理命令"),
                                    cx.listener(|this, _, _, cx| {
                                        this.copy_terminal_proxy_env(cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "btn-toggle-json",
                                    if app.show_config_preview {
                                        crate::i18n::t("收起 JSON")
                                    } else {
                                        crate::i18n::t("查看 JSON")
                                    },
                                    cx.listener(|this, _, _, cx| {
                                        this.show_config_preview = !this.show_config_preview;
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        )
        .children((!app.self_check_items.is_empty()).then(|| {
            div()
                .px_3p5()
                .py_2()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .children(app.self_check_items.iter().map(|it| {
                    pill_badge(
                        format!(
                            "{} {} · {}",
                            if it.ok { "✓" } else { "!" },
                            it.label,
                            it.detail
                        ),
                        if it.ok {
                            theme::sys_green()
                        } else {
                            theme::sys_amber()
                        },
                        if it.ok {
                            theme::tint_green()
                        } else {
                            theme::tint_amber()
                        },
                    )
                }))
        }))
        // Row 3b: 50/50 Exit IP Verification + Top Apps Live Telemetry
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .items_stretch()
                .gap_4()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(inset_group(
                            crate::i18n::t("出口 IP 与分流验证"),
                            Some(
                                app.exit_ip_info
                                    .as_ref()
                                    .map(|i| crate::i18n::t1("上次检测 {0}", &(i.checked_at)))
                                    .unwrap_or_else(|| crate::i18n::t("并发比对直连与代理真实出口 IP").into())
                                    .into(),
                            ),
                            div()
                                .px_3p5()
                                .py_3()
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
                                        .gap_5()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(crate::i18n::t("直连出口 IP")),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(mono_font())
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(theme::sys_green())
                                                        .child(match &app.exit_ip_info {
                                                            Some(info) => match info.direct_ms {
                                                                Some(ms) => format!("{} ({}ms)", info.direct_ip, ms),
                                                                None => info.direct_ip.clone(),
                                                            },
                                                            None => crate::i18n::t("未检测").into(),
                                                        }),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(crate::i18n::t("代理出口 IP")),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(mono_font())
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(theme::sys_blue())
                                                        .child(match &app.exit_ip_info {
                                                            Some(info) => match info.proxy_ms {
                                                                Some(ms) => format!("{} ({}ms)", info.proxy_ip, ms),
                                                                None => info.proxy_ip.clone(),
                                                            },
                                                            None => crate::i18n::t("未检测").into(),
                                                        }),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .flex_shrink_0()
                                        .child(button_subtle(
                                            "ov-btn-check-ip",
                                            if app.checking_exit_ip { crate::i18n::t("检测中...") } else { crate::i18n::t("检测") },
                                            cx.listener(|this, _, _, cx| {
                                                this.run_exit_ip_check();
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            "ov-btn-open-exit-lab",
                                            crate::i18n::t("完整测速 →"),
                                            cx.listener(|this, _, _, cx| {
                                                this.active_tab = ActiveTab::ExitLab;
                                                cx.notify();
                                            }),
                                        )),
                                ),
                        )),
                )
                .child({
                    let mut top_apps: Vec<(String, u64)> = app
                        .traffic_by_process
                        .iter()
                        .map(|(k, &(u, d, _))| (k.clone(), u + d))
                        .collect();
                    top_apps.sort_by_key(|(_, b)| std::cmp::Reverse(*b));
                    top_apps.truncate(4);
                    let max_b = top_apps.first().map(|(_, b)| (*b).max(1)).unwrap_or(1);
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(inset_group(
                            crate::i18n::t("Top 应用实时流量"),
                            Some(
                                crate::i18n::t("点击查看完整排行").into(),
                            ),
                            div()
                                .id("ov-top-apps-card")
                                .px_3p5()
                                .py_2p5()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_tab = ActiveTab::Activity;
                                    this.activity_sub_tab = ActivitySubTab::Analytics;
                                    cx.notify();
                                }))
                                .flex()
                                .flex_col()
                                .gap_1p5()
                                .child(if top_apps.is_empty() {
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(crate::i18n::t("代理产生流量后自动实时统计各应用与节点占比"))
                                        .into_any_element()
                                } else {
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1p5()
                                        .children(top_apps.into_iter().map(|(name, bytes)| {
                                            let ratio = (bytes as f32 / max_b as f32).clamp(0.05, 1.0);
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .gap_2()
                                                .text_xs()
                                                .child(
                                                    div()
                                                        .w(px(110.0))
                                                        .truncate()
                                                        .text_color(theme::text_primary())
                                                        .child(name),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .h(px(5.0))
                                                        .rounded_full()
                                                        .bg(theme::bg_input())
                                                        .overflow_hidden()
                                                        .child(
                                                            div()
                                                                .w(relative(ratio))
                                                                .h_full()
                                                                .rounded_full()
                                                                .bg(theme::sys_blue()),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(64.0))
                                                        .font_family(mono_font())
                                                        .text_color(theme::text_secondary())
                                                        .child(format_bytes(bytes)),
                                                )
                                        }))
                                        .into_any_element()
                                }),
                        ))
                }),
        )
        // Optional expanded sing-box JSON preview
        .children(app.show_config_preview.then(|| {
            inset_group(
                crate::i18n::t("已编译 sing-box 1.14 配置预览"),
                Some(singbox_status.into()),
                div()
                    .id("ov-json-preview-scroll")
                    .max_h(px(280.0))
                    .overflow_y_scroll()
                    .p_3p5()
                    .bg(theme::bg_input())
                    .font_family(mono_font())
                    .text_xs()
                    .text_color(theme::sys_teal())
                    .child(preview_text),
            )
        }))
}

fn speed_stat(label: &'static str, value: String, color: gpui::Rgba) -> impl IntoElement {
    div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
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

fn ov_mode_seg(
    id: &'static str,
    label: &'static str,
    target: ProxyMode,
    current: ProxyMode,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let active = target == current;
    div()
        .id(id)
        .flex_1()
        .h(px(28.0))
        .rounded_md()
        .bg(if active {
            theme::bg_segmented_active()
        } else {
            theme::bg_segmented_track()
        })
        .flex()
        .items_center()
        .justify_center()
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
        .on_click(cx.listener(move |this, _, _, cx| {
            this.set_mode(target);
            cx.notify();
        }))
        .child(label)
}

fn compact_toggle_card(
    id: &'static str,
    title: &'static str,
    desc: impl Into<SharedString>,
    enabled: bool,
    accent: gpui::Rgba,
    on_toggle: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .flex_1()
        .p_3p5()
        .rounded_2xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(
                            div()
                                .w(px(6.0))
                                .h(px(6.0))
                                .rounded_full()
                                .bg(if enabled {
                                    accent
                                } else {
                                    theme::text_tertiary()
                                }),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(title),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(desc.into()),
                ),
        )
        .child(toggle_switch(id, enabled, on_toggle))
}
