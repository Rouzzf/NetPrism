use crate::clash_api::{EndpointExitDetail, EntryNodeDetail, format_bytes};
use crate::components::{button_primary, button_subtle, inset_group, mono_font, pill_badge};
use crate::icons::{IconKind, icon};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString, Styled,
    div, px, relative,
};
use netprism_core::ProxyProtocol;
use netprism_mitm::UnlockStatus;

/// Dedicated Exit Path, Split-Route Matrix, Bandwidth Speed Test & Streaming Unlock Diagnostics Lab.
pub fn render_exit_lab(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let proxy_on = app.config.proxy_enabled;
    let active_node_tag = app
        .live_group_now
        .get("Proxy")
        .cloned()
        .or_else(|| {
            app.config
                .policy_groups
                .iter()
                .find(|g| g.tag == "Proxy")
                .map(|g| g.selected.clone())
        })
        .unwrap_or_else(|| app.config.default_outbound.clone());
    let active_node = app.config.nodes.iter().find(|n| n.tag == active_node_tag);
    let node_proto = active_node
        .map(|n| n.protocol.short_label())
        .unwrap_or("GROUP");
    let node_extras = active_node
        .map(|n| {
            let mut parts = Vec::new();
            if let Some(ref p) = n.plugin {
                parts.push(p.clone());
            }
            if let Some(ref fp) = n.client_fingerprint {
                parts.push(format!("uTLS:{}", fp));
            }
            if n.ws_max_early_data.is_some() {
                parts.push("WS-ED".into());
            }
            parts.join(" · ")
        })
        .unwrap_or_default();

    let exit_rep = app.full_exit_report.clone();
    let matrix = app.split_matrix_results.clone();
    let speed_res = app.speed_test_result.clone();
    let unlock_rep = app.unlock_report.clone();

    let inbound_desc = format!(
        "{} · :{}",
        app.config.inbound_mode.label(),
        app.config.mixed_port
    );
    let mode_desc = format!(
        "{} · {} {}",
        crate::i18n::proxy_mode_label(app.config.mode),
        app.config.route_rules.len(),
        crate::i18n::t("条规则")
    );
    let exit_summary = exit_rep
        .as_ref()
        .map(|r| {
            if r.proxy.error.is_none() {
                format!(
                    "{} {}",
                    r.proxy.ip,
                    r.proxy
                        .rtt_ms
                        .map(|m| format!("({}ms)", m))
                        .unwrap_or_default()
                )
            } else {
                r.proxy.ip.clone()
            }
        })
        .unwrap_or_else(|| crate::i18n::t("待检测").into());

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Action header bar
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
                        .gap_0p5()
                        .min_w_0()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(crate::i18n::t("出口链路与分流实验室 (Exit Lab)")),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("可视化追踪入口 → 策略 → 节点 → 真实出口 IP，一键验证国内/海外分流、真实下载带宽与流媒体解锁")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .flex_shrink_0()
                        .child(button_primary(
                            "el-btn-full-suite",
                            if app.full_exit_running || app.split_matrix_running || app.unlock_running {
                                crate::i18n::t("全链路体检中...")
                            } else {
                                crate::i18n::t("一键全链路体检")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_full_exit_lab_suite();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "el-btn-ip-only",
                            if app.full_exit_running {
                                crate::i18n::t("检测中...")
                            } else {
                                crate::i18n::t("仅测出口 IP")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_full_exit_check();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "el-btn-flush-conns",
                            crate::i18n::t("断开全部旧连接"),
                            cx.listener(|this, _, _, cx| {
                                this.kill_all_connections();
                                cx.notify();
                            }),
                        )),
                ),
        )
        // Section 1: 4-Step Full Path Pipeline Topology (Ingress -> Strategy -> Outbound Node -> Real Exit)
        .child(inset_group(
            crate::i18n::t("全链路数据路径拓扑"),
            Some(
                if proxy_on {
                    crate::i18n::t("切换节点时将通过 Clash API 自动刷新链路并可选断开旧连接")
                } else {
                    crate::i18n::t("代理核心未运行，启动后可获取真实 SOCKS5 直连/代理双路比对")
                }
                .into(),
            ),
            div()
                .p_3p5()
                .flex()
                .flex_row()
                .items_stretch()
                .gap_2()
                .child(pipeline_node_card(
                    crate::i18n::t("1. 本地入口"),
                    inbound_desc,
                    format!("MITM :{} · API :{}", app.config.mitm.listen_port, app.config.clash_api_port),
                    IconKind::Dns,
                    if proxy_on { theme::sys_green() } else { theme::text_tertiary() },
                    if proxy_on { theme::tint_green() } else { theme::bg_pill() },
                ))
                .child(pipeline_arrow())
                .child(pipeline_node_card(
                    crate::i18n::t("2. 路由策略"),
                    mode_desc,
                    if app.config.auto_close_connections_on_switch {
                        crate::i18n::t("切换即断旧连接: 开")
                    } else {
                        crate::i18n::t("切换即断旧连接: 关")
                    },
                    IconKind::Rules,
                    theme::sys_indigo(),
                    theme::tint_indigo(),
                ))
                .child(pipeline_arrow())
                .child(pipeline_node_card(
                    crate::i18n::t("3. 出口节点"),
                    active_node_tag.clone(),
                    if node_extras.is_empty() {
                        node_proto.to_string()
                    } else {
                        format!("{} · {}", node_proto, node_extras)
                    },
                    IconKind::Zap,
                    theme::sys_blue(),
                    theme::tint_blue(),
                ))
                .child(pipeline_arrow())
                .child(pipeline_node_card(
                    crate::i18n::t("4. 真实出口"),
                    exit_summary,
                    exit_rep
                        .as_ref()
                        .map(|r| {
                            if !r.proxy.country.is_empty() {
                                format!("{} {}", r.proxy.country, r.proxy.city).trim().to_string()
                            } else {
                                r.proxy.ip_type.clone()
                            }
                        })
                        .unwrap_or_else(|| crate::i18n::t("点击上方检测").into()),
                    IconKind::Shield,
                    theme::sys_teal(),
                    theme::tint_teal(),
                )),
        ))
        // Section 2: Direct vs Entry (Ingress) vs Exit Deep 3-Card Comparison
        .child({
            let same_ip = exit_rep
                .as_ref()
                .map(|r| {
                    r.direct.error.is_none()
                        && r.proxy.error.is_none()
                        && !r.direct.ip.is_empty()
                        && r.direct.ip == r.proxy.ip
                })
                .unwrap_or(false);
            let split_ok = exit_rep
                .as_ref()
                .map(|r| {
                    r.direct.error.is_none()
                        && r.proxy.error.is_none()
                        && !r.direct.ip.is_empty()
                        && r.direct.ip != r.proxy.ip
                })
                .unwrap_or(false);
            let archetype_badge = exit_rep.as_ref().map(|r| r.route_archetype.clone());
            let (arch_fg, arch_bg) = match archetype_badge.as_deref() {
                Some(a) if a.contains("专线") => (theme::sys_indigo(), theme::tint_indigo()),
                Some(a) if a.contains("多跳") => (theme::sys_amber(), theme::tint_amber()),
                Some(a) if a.contains("直连") => (theme::sys_green(), theme::tint_green()),
                _ => (theme::text_tertiary(), theme::bg_pill()),
            };
            div()
                .w_full()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_secondary())
                                .child(crate::i18n::t("本机直连 / 节点入口 / 真实出口 三段式比对")),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .children(archetype_badge.map(|arch| {
                                    pill_badge(crate::i18n::tr(&arch), arch_fg, arch_bg)
                                }))
                                .children(exit_rep.as_ref().map(|r| {
                                    if split_ok {
                                        pill_badge(
                                            crate::i18n::t1("✓ 分流生效 · {0}", &(r.checked_at)),
                                            theme::sys_green(),
                                            theme::tint_green(),
                                        )
                                        .into_any_element()
                                    } else if same_ip {
                                        pill_badge(
                                            crate::i18n::t("⚠ 出口 IP 相同（请检查代理模式或断开旧连接）"),
                                            theme::sys_amber(),
                                            theme::tint_amber(),
                                        )
                                        .into_any_element()
                                    } else {
                                        pill_badge(
                                            crate::i18n::t1("上次检测 {0}", &(r.checked_at)),
                                            theme::text_tertiary(),
                                            theme::bg_pill(),
                                        )
                                        .into_any_element()
                                    }
                                })),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_stretch()
                        .gap_3()
                        .child(exit_detail_card(
                            crate::i18n::t("1. 本机宽带直连 (DIRECT)"),
                            exit_rep.as_ref().map(|r| &r.direct),
                            theme::sys_green(),
                            theme::tint_green(),
                        ))
                        .child(entry_detail_card(
                            crate::i18n::t("2. 节点入口 / 专线中转 (ENTRY)"),
                            exit_rep.as_ref().and_then(|r| r.entry.as_ref()),
                            exit_rep.as_ref().map(|r| r.route_archetype.as_str()),
                            theme::sys_indigo(),
                            theme::tint_indigo(),
                        ))
                        .child(exit_detail_card(
                            crate::i18n::t1(
                                "3. 真实代理出口 ({0})",
                                &(exit_rep
                                    .as_ref()
                                    .map(|r| r.active_node.clone())
                                    .unwrap_or_else(|| active_node_tag.clone())),
                            ),
                            exit_rep.as_ref().map(|r| &r.proxy),
                            theme::sys_blue(),
                            theme::tint_blue(),
                        )),
                )
        })
        // Section 3: Real 10MB Download Bandwidth Speed Test
        .child(inset_group(
            crate::i18n::t("节点真实下载带宽测速 (10MB Stream)"),
            Some(crate::i18n::t("通过当前节点实时拉取测速流，计算真实吞吐 Mbps / MB/s 与首字节耗时 TTFB").into()),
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
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_5()
                                .child(speed_metric(
                                    crate::i18n::t("下载带宽"),
                                    speed_res
                                        .as_ref()
                                        .filter(|s| s.error.is_none())
                                        .map(|s| format!("{:.1} Mbps", s.throughput_mbps))
                                        .unwrap_or_else(|| "—".into()),
                                    theme::sys_blue(),
                                ))
                                .child(speed_metric(
                                    crate::i18n::t("实际速率"),
                                    speed_res
                                        .as_ref()
                                        .filter(|s| s.error.is_none())
                                        .map(|s| format!("{:.2} MB/s", s.throughput_mb_s))
                                        .unwrap_or_else(|| "—".into()),
                                    theme::sys_green(),
                                ))
                                .child(speed_metric(
                                    "TTFB",
                                    speed_res
                                        .as_ref()
                                        .filter(|s| s.error.is_none())
                                        .map(|s| format!("{} ms", s.ttfb_ms))
                                        .unwrap_or_else(|| "—".into()),
                                    theme::sys_amber(),
                                ))
                                .child(speed_metric(
                                    crate::i18n::t("已传输"),
                                    speed_res
                                        .as_ref()
                                        .filter(|s| s.bytes_downloaded > 0)
                                        .map(|s| format_bytes(s.bytes_downloaded))
                                        .unwrap_or_else(|| "—".into()),
                                    theme::sys_indigo(),
                                )),
                        )
                        .child(button_primary(
                            "el-btn-speed-test",
                            if app.speed_test_running {
                                crate::i18n::t("测速中...")
                            } else {
                                crate::i18n::t("开始 10MB 测速")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_exit_speed_test();
                                cx.notify();
                            }),
                        )),
                )
                .child({
                    let ratio = speed_res
                        .as_ref()
                        .filter(|s| s.error.is_none())
                        .map(|s| (s.throughput_mbps / 500.0).clamp(0.02, 1.0) as f32)
                        .unwrap_or(0.0);
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .w_full()
                                .h(px(8.0))
                                .rounded_full()
                                .bg(theme::bg_input())
                                .overflow_hidden()
                                .child(
                                    div()
                                        .w(relative(ratio))
                                        .h_full()
                                        .rounded_full()
                                        .bg(if ratio > 0.4 {
                                            theme::sys_green()
                                        } else if ratio > 0.12 {
                                            theme::sys_blue()
                                        } else {
                                            theme::sys_amber()
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(
                                    speed_res
                                        .as_ref()
                                        .map(|s| {
                                            if let Some(ref e) = s.error {
                                                crate::i18n::t1("测速异常: {0}", &(e))
                                            } else {
                                                crate::i18n::t2(
                                                    "测速节点: {0} · 完成于 {1}",
                                                    &(s.node_tag),
                                                    &(s.tested_at),
                                                )
                                            }
                                        })
                                        .unwrap_or_else(|| crate::i18n::t("刻度参考: 0 — 500 Mbps（支持 Cloudflare / CacheFly 自动回退）").into()),
                                )
                                .child("0 / 100 / 250 / 500+ Mbps"),
                        )
                }),
        ))
        // Section 4: Split-Routing Matrix + Streaming/AI Unlock Check
        .child(inset_group(
            crate::i18n::t("多目标分流验证矩阵"),
            Some(crate::i18n::t("并发检验国内直连与海外/AI 代理的规则命中、出站链路与真实 HTTP 延迟").into()),
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px_3p5()
                        .py_2()
                        .border_b_1()
                        .border_color(theme::border_hairline())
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
                                .text_xs()
                                .text_color(theme::text_secondary())
                                .child(if matrix.is_empty() {
                                    crate::i18n::t("尚未执行分流验证")
                                } else {
                                    crate::i18n::t("已验证国内 / 海外 / AI 共 9 个代表性站点")
                                }),
                        )
                        .child(button_subtle(
                            "el-btn-run-matrix",
                            if app.split_matrix_running {
                                crate::i18n::t("验证中...")
                            } else {
                                crate::i18n::t("执行分流验证")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_split_matrix_check();
                                cx.notify();
                            }),
                        )),
                )
                .children((!matrix.is_empty()).then(|| {
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .px_3p5()
                                .py_1p5()
                                .bg(theme::bg_topbar())
                                .border_b_1()
                                .border_color(theme::border_subtle())
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_tertiary())
                                .child(div().w(px(90.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("目标")))
                                .child(div().w(px(56.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("类别")))
                                .child(div().flex_1().min_w_0().whitespace_nowrap().truncate().child(crate::i18n::t("命中规则")))
                                .child(div().flex_1().min_w_0().whitespace_nowrap().truncate().child(crate::i18n::t("出站链路")))
                                .child(div().w(px(88.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("状态")))
                                .child(div().w(px(68.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("延迟"))),
                        )
                        .children(matrix.into_iter().enumerate().map(|(i, row)| {
                            let (c_fg, c_bg) = match row.category {
                                "国内" => (theme::sys_green(), theme::tint_green()),
                                "AI" => (theme::sys_indigo(), theme::tint_indigo()),
                                _ => (theme::sys_blue(), theme::tint_blue()),
                            };
                            let (s_fg, s_bg) = if row.ok {
                                (theme::sys_green(), theme::tint_green())
                            } else {
                                (theme::sys_red(), theme::tint_red())
                            };
                            div()
                                .px_3p5()
                                .py_2()
                                .border_t_1()
                                .border_color(if i == 0 {
                                    theme::bg_group()
                                } else {
                                    theme::border_hairline()
                                })
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .text_xs()
                                .overflow_hidden()
                                .child(
                                    div()
                                        .w(px(90.0))
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .truncate()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(row.name),
                                )
                                .child(
                                    div()
                                        .w(px(56.0))
                                        .flex_shrink_0()
                                        .child(pill_badge(crate::i18n::tr(row.category), c_fg, c_bg)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .whitespace_nowrap()
                                        .truncate()
                                        .font_family(mono_font())
                                        .text_color(theme::text_secondary())
                                        .child(row.matched_rule),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .whitespace_nowrap()
                                        .truncate()
                                        .font_family(mono_font())
                                        .text_color(theme::sys_blue())
                                        .child(row.outbound_chain),
                                )
                                .child(
                                    div()
                                        .w(px(88.0))
                                        .flex_shrink_0()
                                        .child(pill_badge(
                                            row.status_code
                                                .map(|c| format!("HTTP {}", c))
                                                .unwrap_or_else(|| crate::i18n::t("不可达").into()),
                                            s_fg,
                                            s_bg,
                                        )),
                                )
                                .child(
                                    div()
                                        .w(px(68.0))
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .font_family(mono_font())
                                        .text_color(match row.rtt_ms {
                                            Some(ms) if ms < 200 => theme::sys_green(),
                                            Some(ms) if ms < 600 => theme::sys_amber(),
                                            Some(_) => theme::sys_red(),
                                            None => theme::text_tertiary(),
                                        })
                                        .child(
                                            row.rtt_ms
                                                .map(|m| format!("{} ms", m))
                                                .unwrap_or_else(|| "—".into()),
                                        ),
                                )
                        }))
                })),
        ))
        // Streaming & AI Unlock Detection
        .child(inset_group(
            crate::i18n::t("流媒体与 AI 解锁检测 (8 项)"),
            Some(
                unlock_rep
                    .as_ref()
                    .map(|r| match r.target_node.as_deref() {
                        Some(node) if !node.is_empty() => crate::i18n::t2(
                            "检测节点: {0} · 上次检测 {1}",
                            &(node),
                            &(r.checked_at),
                        ),
                        _ => crate::i18n::t1("上次检测 {0}", &(r.checked_at)),
                    })
                    .unwrap_or_else(|| {
                        crate::i18n::t(
                            "检测 ChatGPT / Claude / Gemini / YouTube / Netflix / Disney+ / TikTok / Spotify 解锁状态",
                        )
                        .into()
                    })
                    .into(),
            ),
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
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .text_xs()
                                .text_color(theme::text_secondary())
                                .child(if unlock_rep.is_some() {
                                    crate::i18n::t("已完成 8 项流媒体与 AI 可用性探测")
                                } else {
                                    crate::i18n::t("点击右侧按钮或在节点右键菜单中单节点检测")
                                })
                                .children(
                                    unlock_rep
                                        .as_ref()
                                        .and_then(|r| r.target_node.clone())
                                        .map(|node| {
                                            pill_badge(
                                                crate::i18n::t1("目标: {0}", &(node)),
                                                theme::sys_blue(),
                                                theme::tint_blue(),
                                            )
                                        }),
                                ),
                        )
                        .child(button_subtle(
                            "el-btn-run-unlock",
                            if app.unlock_running {
                                crate::i18n::t("检测中...")
                            } else {
                                crate::i18n::t("检测流媒体与 AI 解锁")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_unlock_probe();
                                cx.notify();
                            }),
                        )),
                )
                .children(unlock_rep.map(|rep| {
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .children(rep.results.into_iter().map(|item| {
                            let (fg, bg) = match item.status {
                                UnlockStatus::Unlocked => (theme::sys_green(), theme::tint_green()),
                                UnlockStatus::RegionLimited => (theme::sys_amber(), theme::tint_amber()),
                                UnlockStatus::Blocked => (theme::sys_red(), theme::tint_red()),
                                UnlockStatus::Error => (theme::text_tertiary(), theme::bg_pill()),
                            };
                            div()
                                .min_w(px(170.0))
                                .flex_1()
                                .p_2p5()
                                .rounded_xl()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .truncate()
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(item.service),
                                        )
                                        .child(pill_badge(crate::i18n::tr(item.status.label()), fg, bg)),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(if item.region.is_empty() {
                                            format!("{} ms · {}", item.latency_ms, item.detail)
                                        } else {
                                            format!("{} · {} ms", item.region, item.latency_ms)
                                        }),
                                )
                        }))
                })),
        ))
        // Hint if no real proxy nodes exist
        .children(
            (!app
                .config
                .nodes
                .iter()
                .any(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)))
            .then(|| {
                div()
                    .px_3p5()
                    .py_2p5()
                    .rounded_xl()
                    .bg(theme::tint_amber())
                    .border_1()
                    .border_color(theme::sys_amber())
                    .text_xs()
                    .text_color(theme::sys_amber())
                    .child(crate::i18n::t("提示：当前尚未导入代理节点，请先到「策略与节点」导入订阅或本地配置文件后再执行完整测速。"))
            }),
        )
}

fn pipeline_node_card(
    step_label: impl Into<SharedString>,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    ico: IconKind,
    fg: gpui::Rgba,
    bg: gpui::Rgba,
) -> impl IntoElement {
    div()
        .flex_1()
        .min_w_0()
        .p_3()
        .rounded_xl()
        .bg(theme::bg_elevated())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_col()
        .gap_1p5()
        .overflow_hidden()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex_shrink_0()
                        .rounded_md()
                        .bg(bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ico, 13.0, fg)),
                )
                .child(
                    div()
                        .truncate()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(step_label.into()),
                ),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_primary())
                .child(title.into()),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_xs()
                .text_color(theme::text_secondary())
                .child(subtitle.into()),
        )
}

fn pipeline_arrow() -> impl IntoElement {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .text_color(theme::text_tertiary())
        .child("→")
}

fn exit_detail_card(
    title: impl Into<SharedString>,
    detail: Option<&EndpointExitDetail>,
    accent: gpui::Rgba,
    tint: gpui::Rgba,
) -> impl IntoElement {
    let ip_str = detail
        .map(|d| d.ip.clone())
        .unwrap_or_else(|| crate::i18n::t("未检测").into());
    let loc_str = detail
        .map(|d| {
            let s = format!("{} {}", d.country, d.city).trim().to_string();
            if s.is_empty() { "—".into() } else { s }
        })
        .unwrap_or_else(|| "—".into());
    let asn_str = detail
        .map(|d| {
            if d.asn_org.is_empty() {
                "—".into()
            } else {
                d.asn_org.clone()
            }
        })
        .unwrap_or_else(|| "—".into());
    let rtt_str = detail
        .and_then(|d| d.rtt_ms)
        .map(|m| format!("{} ms", m))
        .unwrap_or_else(|| "—".into());
    let ip_type_badge = detail
        .filter(|d| !d.ip_type.is_empty() && d.error.is_none())
        .map(|d| d.ip_type.clone());

    div()
        .flex_1()
        .min_w_0()
        .p_3p5()
        .rounded_2xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_col()
        .gap_2()
        .overflow_hidden()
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
                        .truncate()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(title.into()),
                )
                .children(ip_type_badge.map(|t| {
                    let is_res = t.contains("家宽");
                    pill_badge(
                        t,
                        if is_res { theme::sys_green() } else { accent },
                        if is_res { theme::tint_green() } else { tint },
                    )
                })),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(accent)
                .child(ip_str),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(theme::text_secondary())
                        .child(format!("{} · {}", loc_str, asn_str)),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .font_family(mono_font())
                        .text_color(theme::text_primary())
                        .child(rtt_str),
                ),
        )
        .children(detail.and_then(|d| d.error.clone()).map(|e| {
            div()
                .truncate()
                .text_xs()
                .text_color(theme::sys_red())
                .child(e)
        }))
}

fn entry_detail_card(
    title: impl Into<SharedString>,
    entry: Option<&EntryNodeDetail>,
    archetype: Option<&str>,
    accent: gpui::Rgba,
    tint: gpui::Rgba,
) -> impl IntoElement {
    let ip_str = entry
        .filter(|e| !e.resolved_ip.is_empty())
        .map(|e| e.resolved_ip.clone())
        .unwrap_or_else(|| crate::i18n::t("未检测").into());
    let host_line = entry
        .map(|e| format!("{}:{}", e.server_host, e.server_port))
        .unwrap_or_else(|| "—".into());
    let loc_str = entry
        .map(|e| {
            let s = format!("{} {}", e.country, e.city).trim().to_string();
            if s.is_empty() { "—".into() } else { s }
        })
        .unwrap_or_else(|| "—".into());
    let isp_str = entry
        .map(|e| {
            if e.isp_org.is_empty() {
                "—".into()
            } else {
                e.isp_org.clone()
            }
        })
        .unwrap_or_else(|| "—".into());
    let rtt_str = entry
        .and_then(|e| e.tcp_rtt_ms)
        .map(|m| format!("TCP {} ms", m))
        .unwrap_or_else(|| "—".into());
    let short_badge = archetype.and_then(|a| {
        if a.contains("专线") {
            Some((crate::i18n::t("专线/中转"), theme::sys_indigo(), theme::tint_indigo()))
        } else if a.contains("多跳") {
            Some((crate::i18n::t("多跳中转"), theme::sys_amber(), theme::tint_amber()))
        } else if a.contains("直连") {
            Some((crate::i18n::t("直连落地"), theme::sys_green(), theme::tint_green()))
        } else {
            None
        }
    });

    div()
        .flex_1()
        .min_w_0()
        .p_3p5()
        .rounded_2xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_col()
        .gap_2()
        .overflow_hidden()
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
                        .truncate()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(title.into()),
                )
                .children(short_badge.map(|(lbl, fg, bg)| pill_badge(lbl, fg, bg))),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(accent)
                .child(ip_str),
        )
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(host_line),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(theme::text_secondary())
                        .child(format!("{} · {}", loc_str, isp_str)),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .font_family(mono_font())
                        .text_color(accent)
                        .px_1p5()
                        .py(px(1.0))
                        .rounded_sm()
                        .bg(tint)
                        .child(rtt_str),
                ),
        )
        .children(entry.and_then(|e| e.error.clone()).map(|e| {
            div()
                .truncate()
                .text_xs()
                .text_color(theme::sys_red())
                .child(e)
        }))
}

fn speed_metric(label: &'static str, value: String, color: gpui::Rgba) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(label),
        )
        .child(
            div()
                .whitespace_nowrap()
                .font_family(mono_font())
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(value),
        )
}
