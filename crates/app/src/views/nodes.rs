use crate::clash_api::format_bytes;
use crate::components::{
    button_danger_ghost, button_primary, button_subtle, mono_font, pill_badge, toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveModal, ActiveTab, ContextMenuTarget, NetPrismApp, NodeSortMode};
use crate::theme;
use gpui::{
    Context, Focusable, FontWeight, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, div, px, relative,
};
use netprism_core::{
    AppConfig, ProxyNode, ProxyProtocol, infer_node_region, is_info_dummy_node,
    node_incompatibility_reason,
};
use std::collections::HashMap;

/// Clean Nano Banana-designed Nodes & Multi-Subscription screen:
/// 1. Compact Multi-Subscription strip (ON/OFF toggle per sub + dashed `+ 导入订阅`)
/// 2. Clean 2-Card Core Policy bar (`节点选择 Proxy` + `自动测速 Auto`)
/// 3. Filter toolbar (All / per-sub chips, search, latency sort, hide timeout, region group)
/// 4. 3-column equal-width region-grouped node card grid with flag, protocol & `家宽`/`IDC`/`专线` ISP badges
pub fn render_nodes(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let subs = app.config.subscriptions.clone();
    let sub_filter = app.node_sub_filter.clone();
    let show_import = app.show_sub_import_bar || subs.is_empty();
    let region_grouped = app.node_region_grouped;
    let collapsed_regions = app.collapsed_regions.clone();
    let sort_mode = app.node_sort_mode;
    let hide_timeout = app.node_hide_timeout;
    let search_q = app
        .node_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    let proxy_group = app.config.policy_groups.iter().find(|g| g.tag == "Proxy");
    let auto_group = app.config.policy_groups.iter().find(|g| g.tag == "Auto");
    let selected_proxy_tag = proxy_group
        .map(|g| g.selected.clone())
        .unwrap_or_else(|| app.config.default_outbound.clone());
    let auto_fastest_tag = auto_group
        .and_then(|g| {
            let live = app.live_group_now.get(&g.tag).cloned();
            live.or_else(|| {
                app.config
                    .nodes
                    .iter()
                    .filter(|n| g.members.contains(&n.tag) && n.latency_ms.is_some())
                    .min_by_key(|n| n.latency_ms.unwrap_or(u32::MAX))
                    .map(|n| n.tag.clone())
            })
        })
        .unwrap_or_else(|| "—".into());

    let user_nodes_all: Vec<ProxyNode> = app
        .config
        .nodes
        .iter()
        .filter(|n| {
            !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                && !is_info_dummy_node(&n.tag)
                && app.config.is_node_source_enabled(n)
        })
        .cloned()
        .collect();

    let total_user_count = user_nodes_all.len();
    let mut nodes: Vec<ProxyNode> = user_nodes_all
        .into_iter()
        .filter(|n| {
            let sub_ok = match sub_filter.as_deref() {
                None => true,
                Some(sid) => n.source_id.as_deref() == Some(sid),
            };
            let q_ok = search_q.is_empty()
                || n.tag.to_ascii_lowercase().contains(&search_q)
                || n.protocol.short_label().to_ascii_lowercase().contains(&search_q)
                || n.isp_org
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&search_q)
                || n.ip_type
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&search_q);
            let t_ok = !hide_timeout || n.latency_ms.is_some();
            sub_ok && q_ok && t_ok
        })
        .collect();

    match sort_mode {
        NodeSortMode::LatencyAsc => nodes.sort_by_key(|n| n.latency_ms.unwrap_or(u32::MAX)),
        NodeSortMode::NameAsc => nodes.sort_by(|a, b| a.tag.cmp(&b.tag)),
        NodeSortMode::Default => {}
    }

    let sel_proxy_ms = app
        .config
        .nodes
        .iter()
        .find(|n| n.tag == selected_proxy_tag)
        .and_then(|n| n.latency_ms);
    let auto_ms = app
        .config
        .nodes
        .iter()
        .find(|n| n.tag == auto_fastest_tag)
        .and_then(|n| n.latency_ms);

    // Build rows of 3 equal-width cards
    let region_order = ["HK", "TW", "SG", "JP", "US", "GB", "KR", "DE", "OTHER"];
    let mut grid_sections: Vec<gpui::AnyElement> = Vec::new();
    if region_grouped {
        let mut buckets: HashMap<&'static str, (netprism_core::RegionInfo, Vec<ProxyNode>)> =
            HashMap::new();
        for n in &nodes {
            let r = infer_node_region(&n.tag);
            buckets
                .entry(r.code)
                .or_insert_with(|| (r, Vec::new()))
                .1
                .push(n.clone());
        }
        for code in region_order {
            let Some((region, mut rnodes)) = buckets.remove(code) else {
                continue;
            };
            if sort_mode == NodeSortMode::LatencyAsc {
                rnodes.sort_by_key(|n| n.latency_ms.unwrap_or(u32::MAX));
            }
            let is_collapsed = collapsed_regions.contains(code);
            let best_ms = rnodes.iter().filter_map(|n| n.latency_ms).min();
            let auto_tag = region.auto_tag.to_string();
            let auto_selected = selected_proxy_tag == auto_tag;
            let count = rnodes.len();

            let mut sec = div()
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
                        .gap_2()
                        .child(
                            div()
                                .id(SharedString::from(format!("reg-hdr-{}", code)))
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.collapsed_regions.remove(code) {
                                        this.collapsed_regions.insert(code.to_string());
                                    }
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(if is_collapsed { "▸" } else { "▾" }),
                                )
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_primary())
                                        .child(format!("{} {} ({})", region.flag, region.name_zh, count)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .id(SharedString::from(format!("reg-auto-{}", code)))
                                        .px_2p5()
                                        .py_1()
                                        .rounded_full()
                                        .bg(if auto_selected {
                                            theme::sys_blue()
                                        } else {
                                            theme::bg_pill()
                                        })
                                        .border_1()
                                        .border_color(if auto_selected {
                                            theme::sys_blue()
                                        } else {
                                            theme::border_hairline()
                                        })
                                        .text_xs()
                                        .text_color(if auto_selected {
                                            theme::text_on_accent()
                                        } else {
                                            theme::text_secondary()
                                        })
                                        .cursor_pointer()
                                                            .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(pid) = this
                                                .config
                                                .policy_groups
                                                .iter()
                                                .find(|g| g.tag == "Proxy")
                                                .map(|g| g.id.clone())
                                            {
                                                this.select_group_member(&pid, &auto_tag);
                                            }
                                            cx.notify();
                                        }))
                                        .child(match best_ms {
                                            Some(ms) => format!("{} {}ms", region.auto_tag, ms),
                                            None => region.auto_tag.to_string(),
                                        }),
                                )
                                .child(button_subtle(
                                    SharedString::from(format!("reg-test-{}", code)),
                                    crate::i18n::t("测速"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.run_region_latency_test(code);
                                        cx.notify();
                                    }),
                                )),
                        ),
                );

            if !is_collapsed {
                sec = sec.child(render_3col_node_grid(&rnodes, &selected_proxy_tag, &app.config, cx));
            }
            grid_sections.push(sec.into_any_element());
        }
    } else if !nodes.is_empty() {
        grid_sections.push(render_3col_node_grid(&nodes, &selected_proxy_tag, &app.config, cx).into_any_element());
    }

    div()
        .flex()
        .flex_col()
        .gap_4()
        // 1. Multi-Subscription Strip
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_stretch()
                        .gap_3()
                        .children(subs.iter().map(|s| {
                            let sid = s.id.clone();
                            let sid_filter = s.id.clone();
                            let sid_del = s.id.clone();
                            let sid_sw = s.id.clone();
                            let sid_p = s.id.clone();
                            let sid_edit = s.id.clone();
                            let sid_raw = s.id.clone();
                            let sid_rev = s.id.clone();
                            let is_local = s.is_local;
                            let is_filtered = sub_filter.as_deref() == Some(s.id.as_str());
                            let missing_legacy_obfs = s.raw_file_path.is_none()
                                && app.config.nodes.iter().any(|n| {
                                    n.source_id.as_deref() == Some(s.id.as_str())
                                        && n.protocol == ProxyProtocol::Shadowsocks
                                        && n.plugin.is_none()
                                        && !n.udp
                                });
                            let total = s.total_bytes;
                            let used = s.upload_bytes.saturating_add(s.download_bytes);
                            let ratio = if total > 0 {
                                (used as f32 / total as f32).clamp(0.0, 1.0)
                            } else {
                                0.0
                            };
                            let quota_txt = if total > 0 {
                                format!("{} / {}", format_bytes(used), format_bytes(total))
                            } else {
                                format!("{} {}", s.node_count, crate::i18n::t("节点"))
                            };
                            let exp_txt = if s.expire_unix > 0 {
                                chrono::DateTime::<chrono::Utc>::from_timestamp(s.expire_unix as i64, 0)
                                    .map(|dt| dt.format("%Y-%m").to_string())
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            };

                            div()
                                .id(SharedString::from(format!("sub-card-{}", s.id)))
                                .min_w(px(240.0))
                                .flex_1()
                                .p_3()
                                .rounded_xl()
                                .bg(theme::bg_group())
                                .border_1()
                                .border_color(if is_filtered {
                                    theme::sys_blue()
                                } else if s.enabled {
                                    theme::border_hairline()
                                } else {
                                    theme::border_subtle()
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.node_sub_filter.as_deref() == Some(sid_filter.as_str()) {
                                        this.node_sub_filter = None;
                                    } else {
                                        this.node_sub_filter = Some(sid_filter.clone());
                                    }
                                    cx.notify();
                                }))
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
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .min_w_0()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_1p5()
                                                        .min_w_0()
                                                        .child(
                                                            div()
                                                                .truncate()
                                                                .text_sm()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(if s.enabled {
                                                                    theme::text_primary()
                                                                } else {
                                                                    theme::text_tertiary()
                                                                })
                                                                .child(s.name.clone()),
                                                        )
                                                        .child(pill_badge(
                                                            if is_local {
                                                                crate::i18n::t("本地文件")
                                                            } else {
                                                                crate::i18n::t("远程订阅")
                                                            },
                                                            if is_local {
                                                                theme::sys_amber()
                                                            } else {
                                                                theme::sys_blue()
                                                            },
                                                            if is_local {
                                                                theme::tint_amber()
                                                            } else {
                                                                theme::tint_blue()
                                                            },
                                                        ))
                                                        .children(missing_legacy_obfs.then(|| {
                                                            pill_badge(
                                                                crate::i18n::t("需重新导入或更新（缺 obfs 插件）"),
                                                                theme::sys_amber(),
                                                                theme::tint_amber(),
                                                            )
                                                        })),
                                                )
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(format!(
                                                            "{} {}{}",
                                                            s.node_count,
                                                            crate::i18n::t("节点"),
                                                            if is_filtered {
                                                                format!(" · {}", crate::i18n::t("已筛选"))
                                                            } else {
                                                                String::new()
                                                            }
                                                        )),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(SharedString::from(format!("sub-en-wrap-{}", s.id)))
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .gap_1p5()
                                                .flex_shrink_0()
                                                .on_click(|_, _, cx| cx.stop_propagation())
                                                .child(toggle_switch(
                                                    SharedString::from(format!("sub-en-{}", s.id)),
                                                    s.enabled,
                                                    cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.toggle_subscription_enabled(&sid_sw);
                                                        cx.notify();
                                                    }),
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .h(px(4.0))
                                        .rounded_full()
                                        .bg(theme::bg_input())
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .w(relative(ratio))
                                                .h_full()
                                                .rounded_full()
                                                .bg(if ratio > 0.85 {
                                                    theme::sys_red()
                                                } else if ratio > 0.65 {
                                                    theme::sys_amber()
                                                } else {
                                                    theme::sys_blue()
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .min_w_0()
                                                .truncate()
                                                .font_family(mono_font())
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(if exp_txt.is_empty() {
                                                    quota_txt
                                                } else {
                                                    format!("{} · {}", quota_txt, exp_txt)
                                                }),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .gap_1()
                                                .flex_shrink_0()
                                                .child(button_subtle(
                                                    SharedString::from(format!("sub-upd-{}", s.id)),
                                                    if is_local {
                                                        crate::i18n::t("重载")
                                                    } else {
                                                        crate::i18n::t("更新")
                                                    },
                                                    cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.refresh_subscription(&sid);
                                                        cx.notify();
                                                    }),
                                                ))
                                                .child(if is_local {
                                                    button_subtle(
                                                        SharedString::from(format!("sub-rev-{}", s.id)),
                                                        crate::i18n::t("定位"),
                                                        cx.listener(move |this, _, _, cx| {
                                                            cx.stop_propagation();
                                                            this.reveal_subscription_file(&sid_rev);
                                                            cx.notify();
                                                        }),
                                                    )
                                                    .into_any_element()
                                                } else {
                                                    button_subtle(
                                                        SharedString::from(format!("sub-updp-{}", s.id)),
                                                        crate::i18n::t("代理"),
                                                        cx.listener(move |this, _, _, cx| {
                                                            cx.stop_propagation();
                                                            this.refresh_subscription_via_proxy(&sid_p);
                                                            cx.notify();
                                                        }),
                                                    )
                                                    .into_any_element()
                                                })
                                                .child(button_subtle(
                                                    SharedString::from(format!("sub-raw-{}", s.id)),
                                                    crate::i18n::t("源码"),
                                                    cx.listener(move |this, _, window, cx| {
                                                        cx.stop_propagation();
                                                        this.open_modal(
                                                            ActiveModal::ViewEditSubscriptionFile(
                                                                sid_raw.clone(),
                                                            ),
                                                            window,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }),
                                                ))
                                                .child(button_subtle(
                                                    SharedString::from(format!("sub-edit-{}", s.id)),
                                                    crate::i18n::t("编辑"),
                                                    cx.listener(move |this, _, window, cx| {
                                                        cx.stop_propagation();
                                                        this.open_modal(
                                                            ActiveModal::EditSubscription(sid_edit.clone()),
                                                            window,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }),
                                                ))
                                                .child(button_danger_ghost(
                                                    SharedString::from(format!("sub-del-{}", s.id)),
                                                    crate::i18n::t("删"),
                                                    cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.delete_subscription(&sid_del);
                                                        cx.notify();
                                                    }),
                                                )),
                                        ),
                                )
                        }))
                        .child(
                            div()
                                .id("btn-toggle-sub-import")
                                .min_w(px(210.0))
                                .flex_1()
                                .p_3()
                                .rounded_xl()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(if show_import {
                                    theme::sys_blue()
                                } else {
                                    theme::border_hairline()
                                })
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .cursor_pointer()
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap_1()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if this.config.subscriptions.is_empty() {
                                        this.show_sub_import_bar = true;
                                        let fh = this.sub_url_input.read(cx).focus_handle(cx);
                                        window.focus(&fh, cx);
                                    } else {
                                        this.show_sub_import_bar = !this.show_sub_import_bar;
                                    }
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_primary())
                                        .child(crate::i18n::t("+ 导入订阅")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(crate::i18n::t("仅导入节点，不覆盖本地规则")),
                                ),
                        ),
                )
                .children(show_import.then(|| {
                    div()
                        .p_3()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().min_w(px(220.0)).child(app.sub_url_input.clone()))
                                .child(button_primary(
                                    "btn-sub-import",
                                    if app.fetching_sub {
                                        crate::i18n::t("拉取中...")
                                    } else {
                                        crate::i18n::t("导入")
                                    },
                                    cx.listener(|this, _, _, cx| {
                                        this.import_subscription_input(cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "btn-sub-import-local",
                                    crate::i18n::t("导入本地文件"),
                                    cx.listener(|this, _, _, cx| {
                                        this.import_local_subscription_file();
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "btn-sub-import-clip",
                                    crate::i18n::t("剪贴板导入"),
                                    cx.listener(|this, _, _, cx| {
                                        this.import_subscription_from_clipboard(cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "btn-add-manual-node",
                                    crate::i18n::t("+ 添加节点"),
                                    cx.listener(|this, _, window, cx| {
                                        this.open_modal(ActiveModal::EditProxyNode(None), window, cx);
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().child(app.sub_include_input.clone()))
                                .child(div().flex_1().child(app.sub_exclude_input.clone())),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("支持直接将 .yaml / .yml / .json / .conf / .txt / .sgmodule 文件拖入窗口导入")),
                        )
                        .children(app.sub_last_feedback.as_ref().map(|(msg, is_err)| {
                            div()
                                .text_xs()
                                .text_color(if *is_err {
                                    theme::sys_red()
                                } else {
                                    theme::sys_green()
                                })
                                .child(msg.clone())
                        }))
                })),
        )
        // 2. Clean 2-Card Core Policy Bar (ONLY Proxy & Auto!)
        .child(
            div()
                .flex()
                .flex_row()
                .gap_3()
                .child(
                    div()
                        .id("core-card-proxy")
                        .flex_1()
                        .min_w_0()
                        .p_3p5()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_2()
                        .border_color(if selected_proxy_tag != "Auto" {
                            theme::sys_blue()
                        } else {
                            theme::border_hairline()
                        })
                        .flex()
                        .flex_col()
                        .gap_1p5()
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
                                        .child(crate::i18n::t("节点选择 (Proxy)")),
                                )
                                .child(pill_badge(crate::i18n::t("手动选择"), theme::sys_blue(), theme::tint_blue())),
                        )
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
                                        .text_color(theme::text_secondary())
                                        .child(match sel_proxy_ms {
                                            Some(ms) => crate::i18n::t2("当前: {0} ({1}ms)", &(selected_proxy_tag), &(ms)),
                                            None => crate::i18n::t1("当前: {0}", &(selected_proxy_tag)),
                                        }),
                                )
                                .child(button_subtle(
                                    "btn-probe-ip-intel",
                                    if app.ip_intel_running {
                                        crate::i18n::t("检测中...")
                                    } else {
                                        crate::i18n::t("检测家宽/IDC")
                                    },
                                    cx.listener(|this, _, _, cx| {
                                        this.probe_active_exit_node_intel();
                                        cx.notify();
                                    }),
                                )),
                        ),
                )
                .child(
                    div()
                        .id("core-card-auto")
                        .flex_1()
                        .min_w_0()
                        .p_3p5()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_2()
                        .border_color(if selected_proxy_tag == "Auto" {
                            theme::sys_teal()
                        } else {
                            theme::border_hairline()
                        })
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(pid) = this
                                .config
                                .policy_groups
                                .iter()
                                .find(|g| g.tag == "Proxy")
                                .map(|g| g.id.clone())
                            {
                                this.select_group_member(&pid, "Auto");
                            }
                            cx.notify();
                        }))
                        .flex()
                        .flex_col()
                        .gap_1p5()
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
                                        .child(crate::i18n::t("自动测速 (Auto)")),
                                )
                                .child(pill_badge(crate::i18n::t("自动择优"), theme::sys_teal(), theme::tint_teal())),
                        )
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
                                        .text_color(theme::text_secondary())
                                        .child(match auto_ms {
                                            Some(ms) => crate::i18n::t2("当前最快: {0} ({1}ms)", &(auto_fastest_tag), &(ms)),
                                            None => crate::i18n::t1("当前最快: {0}", &(auto_fastest_tag)),
                                        }),
                                )
                                .child(button_subtle(
                                    "btn-latency-all",
                                    if app.testing_latency {
                                        crate::i18n::t("测速中...")
                                    } else {
                                        crate::i18n::t("一键测速")
                                    },
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.run_latency_test();
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        )
        // 3. Clean Filter & Toolbar Row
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
                        .gap_1p5()
                        .child(sub_filter_chip(
                            "sf-all",
                            format!("{} ({})", crate::i18n::t("全部"), total_user_count),
                            sub_filter.is_none(),
                            cx.listener(|this, _, _, cx| {
                                this.node_sub_filter = None;
                                cx.notify();
                            }),
                        ))
                        .children(subs.iter().map(|s| {
                            let active = sub_filter.as_deref() == Some(s.id.as_str());
                            let sid = s.id.clone();
                            sub_filter_chip(
                                SharedString::from(format!("sf-{}", s.id)),
                                s.name.clone(),
                                active,
                                cx.listener(move |this, _, _, cx| {
                                    this.node_sub_filter = Some(sid.clone());
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(210.0)).child(app.node_search_input.clone()))
                        .children((!subs.is_empty()).then(|| {
                            button_subtle(
                                "btn-refresh-all-subs",
                                crate::i18n::t("全部更新"),
                                cx.listener(|this, _, _, cx| {
                                    this.refresh_all_subscriptions();
                                    cx.notify();
                                }),
                            )
                        }))
                        .children((total_user_count > 0).then(|| {
                            button_subtle(
                                "btn-export-all-uris",
                                crate::i18n::t("导出链接"),
                                cx.listener(|this, _, _, cx| {
                                    this.export_all_nodes_uri_to_clipboard(cx);
                                    cx.notify();
                                }),
                            )
                        }))
                        .child(button_subtle(
                            "btn-node-sort",
                            match sort_mode {
                                NodeSortMode::Default => crate::i18n::t("排序: 默认"),
                                NodeSortMode::LatencyAsc => crate::i18n::t("排序: 延迟升序"),
                                NodeSortMode::NameAsc => crate::i18n::t("排序: 名称"),
                            },
                            cx.listener(|this, _, _, cx| {
                                this.node_sort_mode = match this.node_sort_mode {
                                    NodeSortMode::Default => NodeSortMode::LatencyAsc,
                                    NodeSortMode::LatencyAsc => NodeSortMode::NameAsc,
                                    NodeSortMode::NameAsc => NodeSortMode::Default,
                                };
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-node-unified-delay",
                            if app.config.unified_delay {
                                crate::i18n::t("✓ 统一延迟")
                            } else {
                                crate::i18n::t("统一延迟")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_unified_delay();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-node-unlock-check",
                            crate::i18n::t("解锁检测"),
                            cx.listener(|this, _, _, cx| {
                                this.active_tab = ActiveTab::ExitLab;
                                this.run_unlock_probe();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-node-hide-timeout",
                            if hide_timeout {
                                crate::i18n::t("✓ 隐藏超时")
                            } else {
                                crate::i18n::t("隐藏超时")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.node_hide_timeout = !this.node_hide_timeout;
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-node-group-toggle",
                            if region_grouped {
                                crate::i18n::t("按地区分组")
                            } else {
                                crate::i18n::t("平铺")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.node_region_grouped = !this.node_region_grouped;
                                cx.notify();
                            }),
                        )),
                ),
        )
        // 4. 3-Column Equal-Width Region-Grouped Node Grid
        .child(if grid_sections.is_empty() {
            if total_user_count == 0 {
                div()
                    .p_8()
                    .rounded_xl()
                    .bg(theme::bg_group())
                    .border_1()
                    .border_color(theme::border_hairline())
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .child(icon(IconKind::Policy, 28.0, theme::sys_blue()))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_primary())
                            .child(crate::i18n::t("尚未添加任何代理节点")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(crate::i18n::t("支持拖拽或导入本地 Clash YAML / sing-box JSON / Surge .conf / 节点链接，不会覆盖内置分流规则")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .justify_center()
                            .gap_2()
                            .child(button_primary(
                                "empty-import-local",
                                crate::i18n::t("导入本地文件"),
                                cx.listener(|this, _, _, cx| {
                                    this.import_local_subscription_file();
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "empty-import-clip",
                                crate::i18n::t("从剪贴板导入"),
                                cx.listener(|this, _, _, cx| {
                                    this.import_subscription_from_clipboard(cx);
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "empty-add-remote",
                                crate::i18n::t("添加远程订阅"),
                                cx.listener(|this, _, window, cx| {
                                    this.show_sub_import_bar = true;
                                    let fh = this.sub_url_input.read(cx).focus_handle(cx);
                                    window.focus(&fh, cx);
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "empty-add-manual",
                                crate::i18n::t("手动添加节点"),
                                cx.listener(|this, _, window, cx| {
                                    this.open_modal(ActiveModal::EditProxyNode(None), window, cx);
                                    cx.notify();
                                }),
                            )),
                    )
                    .into_any_element()
            } else {
                div()
                    .p_8()
                    .rounded_xl()
                    .bg(theme::bg_group())
                    .border_1()
                    .border_color(theme::border_hairline())
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("当前筛选条件下没有匹配的节点"))
                    .into_any_element()
            }
        } else {
            div()
                .flex()
                .flex_col()
                .gap_4()
                .children(grid_sections)
                .into_any_element()
        })
}

fn sub_filter_chip(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .h(px(28.0))
        .px_2p5()
        .rounded_lg()
        .bg(if active { theme::sys_blue() } else { theme::bg_pill() })
        .border_1()
        .border_color(if active { theme::sys_blue() } else { theme::border_hairline() })
        .flex()
        .items_center()
        .text_xs()
        .font_weight(if active { FontWeight::MEDIUM } else { FontWeight::NORMAL })
        .text_color(if active { theme::text_on_accent() } else { theme::text_secondary() })
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
}

fn render_3col_node_grid(
    nodes: &[ProxyNode],
    selected_proxy_tag: &str,
    config: &AppConfig,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let mut rows = Vec::new();
    for chunk in nodes.chunks(3) {
        let mut row = div()
            .w_full()
            .flex()
            .flex_row()
            .items_stretch()
            .gap_3();
        for n in chunk {
            let is_sel = n.tag == selected_proxy_tag;
            let incompat = node_incompatibility_reason(config, n);
            let has_plugin = n.plugin.is_some();
            let has_utls = n.client_fingerprint.is_some();
            let tag_click = n.tag.clone();
            let nid_edit = n.id.clone();
            let nid_del = n.id.clone();
            let node_ctx = n.clone();
            let region = infer_node_region(&n.tag);
            let display_name = if n.tag.starts_with(region.flag) {
                n.tag.clone()
            } else {
                format!("{} {}", region.flag, n.tag)
            };
            let (lat_text, lat_color) = match n.latency_ms {
                Some(ms) if ms < 100 => (format!("{}ms", ms), theme::sys_green()),
                Some(ms) if ms < 250 => (format!("{}ms", ms), theme::sys_amber()),
                Some(ms) => (format!("{}ms", ms), theme::sys_red()),
                None => ("—".into(), theme::text_tertiary()),
            };
            let line_badge: Option<(String, gpui::Rgba, gpui::Rgba)> =
                match (n.ip_type.as_deref(), n.isp_org.as_deref()) {
                    (Some(t), Some(o)) if t.contains("家宽") => {
                        Some((format!("{} · {}", t, o), theme::sys_green(), theme::tint_green()))
                    }
                    (Some(t), None) if t.contains("家宽") => {
                        Some((t.to_string(), theme::sys_green(), theme::tint_green()))
                    }
                    (Some(t), Some(o)) if t == "专线" => {
                        Some((format!("{} · {}", t, o), theme::sys_indigo(), theme::tint_indigo()))
                    }
                    (Some(t), Some(o)) => {
                        Some((format!("{} · {}", t, o), theme::text_secondary(), theme::bg_pill()))
                    }
                    (Some(t), None) => {
                        Some((t.to_string(), theme::text_secondary(), theme::bg_pill()))
                    }
                    (None, Some(o)) => {
                        Some((o.to_string(), theme::text_secondary(), theme::bg_pill()))
                    }
                    _ => None,
                };

            row = row.child(
                div()
                    .id(SharedString::from(format!("ncard-{}", n.id)))
                    .flex_1()
                    .min_w_0()
                    .h(px(66.0))
                    .px_3()
                    .py_2()
                    .rounded_xl()
                    .bg(if is_sel {
                        theme::tint_blue()
                    } else {
                        theme::bg_group()
                    })
                    .border_1()
                    .border_color(if is_sel {
                        theme::sys_blue()
                    } else {
                        theme::border_hairline()
                    })
                    .hover(|s| s.bg(theme::bg_row_hover()))
                    .cursor_pointer()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                            this.open_context_menu(
                                ev.position,
                                ContextMenuTarget::ProxyNode(node_ctx.clone()),
                            );
                            cx.notify();
                        }),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(pid) = this
                            .config
                            .policy_groups
                            .iter()
                            .find(|g| g.tag == "Proxy")
                            .map(|g| g.id.clone())
                        {
                            this.select_group_member(&pid, &tag_click);
                        } else {
                            this.set_default_outbound(&tag_click);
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
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(display_name),
                            )
                            .children(is_sel.then(|| icon(IconKind::Shield, 12.0, theme::sys_blue()))),
                    )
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
                                    .gap_1()
                                    .overflow_hidden()
                                    .child(pill_badge(
                                        n.protocol.short_label(),
                                        theme::text_tertiary(),
                                        theme::bg_input(),
                                    ))
                                    .children(incompat.map(|reason| {
                                        pill_badge(
                                            crate::i18n::t1("不支持: {0}", &(reason)),
                                            theme::sys_amber(),
                                            theme::tint_amber(),
                                        )
                                    }))
                                    .children((incompat.is_none() && has_plugin).then(|| {
                                        pill_badge("OBFS", theme::sys_teal(), theme::tint_teal())
                                    }))
                                    .children((incompat.is_none() && has_utls).then(|| {
                                        pill_badge("uTLS", theme::sys_indigo(), theme::tint_indigo())
                                    }))
                                    .children(incompat.is_none().then_some(line_badge).flatten().map(|(txt, fg, bg)| {
                                        pill_badge(txt, fg, bg)
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(lat_color)
                                            .child(lat_text),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("nedit-{}", n.id)))
                                            .w(px(22.0))
                                            .h(px(22.0))
                                            .rounded_md()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .hover(|s| {
                                                s.bg(theme::bg_pill_hover())
                                                    .text_color(theme::text_primary())
                                            })
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                cx.stop_propagation();
                                                this.open_modal(
                                                    ActiveModal::EditProxyNode(Some(nid_edit.clone())),
                                                    window,
                                                    cx,
                                                );
                                                cx.notify();
                                            }))
                                            .child("⋯"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("ndel-{}", n.id)))
                                            .w(px(22.0))
                                            .h(px(22.0))
                                            .rounded_md()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .hover(|s| {
                                                s.bg(theme::tint_red())
                                                    .text_color(theme::sys_red())
                                            })
                                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.delete_node(&nid_del);
                                                cx.notify();
                                            }))
                                            .child("×"),
                                    ),
                            ),
                    ),
            );
        }
        // Invisible spacers so partial last rows keep exact 1/3 column width!
        for _ in chunk.len()..3 {
            row = row.child(div().flex_1().min_w_0());
        }
        rows.push(row);
    }
    div().flex().flex_col().gap_2p5().children(rows)
}
