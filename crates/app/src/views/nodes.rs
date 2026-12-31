use crate::clash_api::format_bytes;
use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveModal, NetPrismApp, NodeSortMode};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, relative,
};
use netprism_core::{PolicyGroupKind, ProxyProtocol};

pub fn render_nodes(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let groups = app.config.policy_groups.clone();
    let mut nodes = app.config.nodes.clone();
    let user_node_count = nodes
        .iter()
        .filter(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block))
        .count();
    let default_tag = app.config.default_outbound.clone();
    let subs = app.config.subscriptions.clone();

    let search_q = app
        .node_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let sort_mode = app.node_sort_mode;
    let hide_timeout = app.node_hide_timeout;
    let collapsed_groups = app.collapsed_groups.clone();

    // Filter + sort nodes for the grid
    nodes.retain(|n| {
        let is_builtin = matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block);
        let match_q = search_q.is_empty()
            || n.tag.to_ascii_lowercase().contains(&search_q)
            || n.protocol.short_label().to_ascii_lowercase().contains(&search_q)
            || n.server.to_ascii_lowercase().contains(&search_q);
        let match_timeout = !hide_timeout || is_builtin || n.latency_ms.is_some();
        match_q && match_timeout
    });
    match sort_mode {
        NodeSortMode::LatencyAsc => {
            nodes.sort_by_key(|n| n.latency_ms.unwrap_or(u32::MAX));
        }
        NodeSortMode::NameAsc => {
            nodes.sort_by(|a, b| a.tag.cmp(&b.tag));
        }
        NodeSortMode::Default => {}
    }

    let all_nodes_ref = &app.config.nodes;

    div()
        .flex()
        .flex_col()
        .gap_4()
        // 1. Subscription Import & URL-Test Toolbar
        .child(inset_group(
            crate::i18n::t("订阅导入与测速（对标 Clash Verge / Surge）"),
            Some(
                if app.fetching_sub {
                    crate::i18n::t("正在拉取远程订阅（支持 302 重定向 / gzip / br / HTTP2 / 代理回退）...")
                } else {
                    crate::i18n::t("支持 Surge [Proxy]/[Proxy Group] · Clash YAML (含策略组) · sing-box JSON · VMess/SS/VLESS/HY2/TUIC")
                }
                .into(),
            ),
            div()
                .p_3()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().child(app.sub_url_input.clone()))
                        .child(button_primary(
                            "btn-sub-import",
                            if app.fetching_sub { crate::i18n::t("拉取中...") } else { crate::i18n::t("导入") },
                            cx.listener(|this, _, _, cx| {
                                this.import_subscription_input(cx);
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
                        ))
                        .child(button_subtle(
                            "btn-add-policy-group",
                            crate::i18n::t("+ 策略组"),
                            cx.listener(|this, _, window, cx| {
                                this.open_modal(ActiveModal::EditPolicyGroup(None), window, cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-latency-all",
                            if app.testing_latency {
                                crate::i18n::t("测速中...")
                            } else if app.config.proxy_enabled {
                                crate::i18n::t("URL-Test 测速")
                            } else {
                                crate::i18n::t("TCP 测速")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.run_latency_test();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-unlock-probe",
                            if app.unlock_running { crate::i18n::t("检测中...") } else { crate::i18n::t("AI / 流媒体解锁") },
                            cx.listener(|this, _, _, cx| {
                                this.run_unlock_probe();
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().min_w(px(180.0)).child(app.sub_include_input.clone()))
                        .child(div().flex_1().min_w(px(200.0)).child(app.sub_exclude_input.clone()))
                        .child(button_subtle(
                            "btn-sub-preset-exc",
                            crate::i18n::t("预设过滤广告/到期"),
                            cx.listener(|this, _, _, cx| {
                                let pat = "剩余|流量|过期|到期|官网|套餐|Traffic|Expire";
                                this.sub_exclude_input
                                    .update(cx, |tf, cx| tf.set_value(pat, cx));
                                this.sub_filter_exclude = pat.to_string();
                                cx.notify();
                            }),
                        )),
                )
                .children(app.unlock_report.clone().map(|rep| {
                    div()
                        .p_2()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1p5()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t2("解锁检测 ({0} · {1}):", &(if rep.via_proxy { crate::i18n::t("代理") } else { crate::i18n::t("直连") }), &(rep.checked_at))),
                        )
                        .children(rep.results.into_iter().map(|r| {
                            let (fg, bg) = match r.status {
                                netprism_mitm::UnlockStatus::Unlocked => (theme::sys_green(), theme::tint_green()),
                                netprism_mitm::UnlockStatus::RegionLimited => (theme::sys_amber(), theme::tint_amber()),
                                netprism_mitm::UnlockStatus::Blocked => (theme::sys_red(), theme::tint_red()),
                                netprism_mitm::UnlockStatus::Error => (theme::text_tertiary(), theme::bg_pill()),
                            };
                            let loc_s = if r.region.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", r.region)
                            };
                            pill_badge(
                                format!("{} {}{} ({}ms)", r.service, r.status.label(), loc_s, r.latency_ms),
                                fg,
                                bg,
                            )
                        }))
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1p5()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("测速地址:")),
                        )
                        .children(
                            [
                                ("tu-g", "Google 204", "http://www.gstatic.com/generate_204"),
                                ("tu-cf", "Cloudflare", "http://cp.cloudflare.com/generate_204"),
                                ("tu-ap", "Apple", "http://captive.apple.com/hotspot-detect.html"),
                            ]
                            .into_iter()
                            .map(|(id, lbl, url)| {
                                let active = app.config.url_test_url == url;
                                if active {
                                    button_primary(
                                        id,
                                        lbl,
                                        cx.listener(move |this, _, _, cx| {
                                            this.set_url_test_url(url);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                } else {
                                    button_subtle(
                                        id,
                                        lbl,
                                        cx.listener(move |this, _, _, cx| {
                                            this.set_url_test_url(url);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                }
                            }),
                        ),
                )
                .children(app.sub_last_feedback.as_ref().map(|(msg, is_err)| {
                    div()
                        .px_2p5()
                        .py_1p5()
                        .rounded_md()
                        .bg(if *is_err {
                            theme::tint_red()
                        } else {
                            theme::tint_green()
                        })
                        .text_xs()
                        .text_color(if *is_err {
                            theme::sys_red()
                        } else {
                            theme::sys_green()
                        })
                        .child(msg.clone())
                })),
        ))
        // 2. Clash Verge-style Subscription Cards (traffic quota progress bar, expiry, direct/proxy update)
        .child(if subs.is_empty() {
            div().into_any_element()
        } else {
            let show_refresh_all = subs.len() > 1;
            inset_group(
                crate::i18n::t1("已导入订阅源 ({0})", &(subs.len())),
                Some(crate::i18n::t("自动解析 subscription-userinfo 流量配额、到期时间与机场文件名").into()),
                div()
                    .flex()
                    .flex_col()
                    .children(show_refresh_all.then(|| {
                        div()
                            .px_3p5()
                            .py_2()
                            .border_b_1()
                            .border_color(theme::border_subtle())
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_tertiary())
                                    .child(crate::i18n::t("更新订阅时自动同步替换旧节点并保留历史延迟")),
                            )
                            .child(button_subtle(
                                "btn-sub-refresh-all",
                                if app.fetching_sub { crate::i18n::t("队列更新中...") } else { crate::i18n::t("全部更新") },
                                cx.listener(|this, _, _, cx| {
                                    this.refresh_all_subscriptions();
                                    cx.notify();
                                }),
                            ))
                    }))
                    .children(subs.into_iter().enumerate().map(|(i, s)| {
                        let sub_id_ref = s.id.clone();
                        let sub_id_px = s.id.clone();
                        let sub_id_del = s.id.clone();
                        let used = s.upload_bytes.saturating_add(s.download_bytes);
                        let has_quota = s.total_bytes > 0;
                        let ratio = if has_quota {
                            (used as f32 / s.total_bytes as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let rem_pct = ((1.0 - ratio) * 100.0).round() as u32;
                        let expire_label = if s.expire_unix > 0 {
                            chrono::DateTime::from_timestamp(s.expire_unix as i64, 0)
                                .map(|dt| crate::i18n::t1("到期 {0}", &(dt.format("%Y-%m-%d"))))
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };

                        div()
                            .px_3p5()
                            .py_3()
                            .border_t_1()
                            .border_color(if i == 0 {
                                theme::bg_group()
                            } else {
                                theme::border_hairline()
                            })
                            .flex()
                            .flex_col()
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
                                            .gap_0p5()
                                            .flex_1()
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .text_sm()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(theme::text_primary())
                                                            .child(s.name),
                                                    )
                                                    .child(pill_badge(
                                                        crate::i18n::t1("{0} 节点", &(s.node_count)),
                                                        theme::sys_blue(),
                                                        theme::tint_blue(),
                                                    ))
                                                    .children((!expire_label.is_empty()).then(|| {
                                                        pill_badge(
                                                            expire_label,
                                                            theme::sys_teal(),
                                                            theme::tint_teal(),
                                                        )
                                                    }))
                                                    .children((s.update_interval_hours > 0).then(|| {
                                                        pill_badge(
                                                            crate::i18n::t1("{0}h 更新", &(s.update_interval_hours)),
                                                            theme::text_secondary(),
                                                            theme::bg_pill(),
                                                        )
                                                    })),
                                            )
                                            .child(
                                                div()
                                                    .font_family(mono_font())
                                                    .text_xs()
                                                    .truncate()
                                                    .text_color(theme::text_tertiary())
                                                    .child(crate::i18n::t2("{0} · 上次 {1}", &(s.url), &(s.last_updated))),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .child(button_subtle(
                                                SharedString::from(format!("sub-ref-{}", s.id)),
                                                crate::i18n::t("更新"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.refresh_subscription(&sub_id_ref);
                                                    cx.notify();
                                                }),
                                            ))
                                            .child(button_subtle(
                                                SharedString::from(format!("sub-pxref-{}", s.id)),
                                                crate::i18n::t("代理更新"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.refresh_subscription_via_proxy(&sub_id_px);
                                                    cx.notify();
                                                }),
                                            ))
                                            .child(button_danger_ghost(
                                                SharedString::from(format!("sub-del-{}", s.id)),
                                                crate::i18n::t("删"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.delete_subscription(&sub_id_del);
                                                    cx.notify();
                                                }),
                                            )),
                                    ),
                            )
                            .children(has_quota.then(|| {
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .w_full()
                                            .h(px(6.0))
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
                                                        theme::sys_green()
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .justify_between()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(crate::i18n::t2("已用 {0} / 总计 {1}", &(format_bytes(used)), &(format_bytes(s.total_bytes))))
                                            .child(crate::i18n::t1("剩余 {0}%", &(rem_pct))),
                                    )
                            }))
                    })),
            )
            .into_any_element()
        })
        // Clean empty state when user hasn't imported any nodes yet
        .child(if user_node_count == 0 {
            div()
                .p_4()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .text_xs()
                .text_color(theme::text_secondary())
                .child(crate::i18n::t("当前为纯净配置，尚未添加代理节点。请在上方粘贴订阅链接（https://）或 Surge [Proxy] / Clash YAML / sing-box JSON / 节点 URI 后点击「导入」或按回车。"))
                .into_any_element()
        } else {
            div().into_any_element()
        })
        // 3. Node Filter / Sort Toolbar
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().child(app.node_search_input.clone()))
                .child(button_subtle(
                    "btn-node-sort",
                    crate::i18n::t1("排序: {0}", &(sort_mode.label())),
                    cx.listener(|this, _, _, cx| {
                        this.node_sort_mode = this.node_sort_mode.next();
                        cx.notify();
                    }),
                ))
                .child(if hide_timeout {
                    button_primary(
                        "btn-node-hide-to",
                        crate::i18n::t("✓ 隐藏超时"),
                        cx.listener(|this, _, _, cx| {
                            this.node_hide_timeout = !this.node_hide_timeout;
                            cx.notify();
                        }),
                    )
                    .into_any_element()
                } else {
                    button_subtle(
                        "btn-node-hide-to",
                        crate::i18n::t("隐藏超时"),
                        cx.listener(|this, _, _, cx| {
                            this.node_hide_timeout = !this.node_hide_timeout;
                            cx.notify();
                        }),
                    )
                    .into_any_element()
                }),
        )
        // 4. Collapsible Policy Groups with per-group delay test & auto-fastest
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .px_1()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .child(crate::i18n::t1("策略组 (Policy Groups · {0})", &(groups.len()))),
                )
                .children(groups.into_iter().map(|group| {
                    let gid = group.id.clone();
                    let gid_fold = group.id.clone();
                    let gid_test = group.id.clone();
                    let gid_best = group.id.clone();
                    let gid_edit = group.id.clone();
                    let gid_del = group.id.clone();
                    let has_filter = group
                        .include_filter
                        .as_deref()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false);
                    let inc_badge = group.include_filter.clone().unwrap_or_default();
                    let is_collapsed = collapsed_groups.contains(&group.id);
                    let is_default_grp = group.tag == default_tag;
                    let is_auto_grp =
                        matches!(group.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback);
                    let live_now = app.live_group_now.get(&group.tag).cloned();
                    let selected = group.selected.clone();
                    let tag_set = group.tag.clone();
                    let can_delete_grp = group.tag != "Proxy";

                    let mut members = group.resolve_members(&app.config.nodes);
                    members.retain(|m| {
                        let match_q = search_q.is_empty()
                            || m.to_ascii_lowercase().contains(&search_q);
                        let m_lat = all_nodes_ref
                            .iter()
                            .find(|n| n.tag == *m)
                            .and_then(|n| n.latency_ms);
                        let is_special = matches!(m.as_str(), "DIRECT" | "BLOCK")
                            || app.config.policy_groups.iter().any(|g| g.tag == *m);
                        match_q && (!hide_timeout || is_special || m_lat.is_some())
                    });
                    match sort_mode {
                        NodeSortMode::LatencyAsc => {
                            members.sort_by_key(|m| {
                                all_nodes_ref
                                    .iter()
                                    .find(|n| n.tag == *m)
                                    .and_then(|n| n.latency_ms)
                                    .unwrap_or(u32::MAX)
                            });
                        }
                        NodeSortMode::NameAsc => {
                            members.sort();
                        }
                        NodeSortMode::Default => {}
                    }

                    div()
                        .p_3p5()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(if is_default_grp {
                            theme::border_focus()
                        } else {
                            theme::border_hairline()
                        })
                        .flex()
                        .flex_col()
                        .gap_2p5()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .id(SharedString::from(format!("grp-hdr-{}", gid_fold)))
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_group_collapsed(&gid_fold);
                                            cx.notify();
                                        }))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(if is_collapsed { "▸" } else { "▾" }),
                                        )
                                        .child(icon(IconKind::Policy, 15.0, theme::sys_blue()))
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(group.tag),
                                        )
                                        .child(pill_badge(
                                            crate::i18n::policy_group_kind_label(group.kind),
                                            theme::sys_teal(),
                                            theme::tint_teal(),
                                        ))
                                        .children(has_filter.then(|| {
                                            pill_badge(
                                                crate::i18n::t1("筛选: {0}", &(inc_badge)),
                                                theme::sys_indigo(),
                                                theme::tint_indigo(),
                                            )
                                        }))
                                        .child(pill_badge(
                                            if is_auto_grp {
                                                crate::i18n::t2("自动选中: {0} ({1} 项)", &(live_now.as_deref().unwrap_or(selected.as_str())), &(members.len()))
                                            } else {
                                                crate::i18n::t2("当前: {0} ({1} 项)", &(selected), &(members.len()))
                                            },
                                            theme::sys_green(),
                                            theme::tint_green(),
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .child(button_subtle(
                                            SharedString::from(format!("grp-test-{}", group.id)),
                                            crate::i18n::t("测速"),
                                            cx.listener(move |this, _, _, cx| {
                                                this.run_group_latency_test(&gid_test);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            SharedString::from(format!("grp-best-{}", group.id)),
                                            crate::i18n::t("选最快"),
                                            cx.listener(move |this, _, _, cx| {
                                                this.auto_select_fastest_in_group(&gid_best);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            SharedString::from(format!("grp-edit-{}", group.id)),
                                            crate::i18n::t("编辑"),
                                            cx.listener(move |this, _, window, cx| {
                                                this.open_modal(
                                                    ActiveModal::EditPolicyGroup(Some(gid_edit.clone())),
                                                    window,
                                                    cx,
                                                );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            SharedString::from(format!("grp-def-{}", group.id)),
                                            if is_default_grp { crate::i18n::t("默认出站") } else { crate::i18n::t("设为默认") },
                                            cx.listener(move |this, _, _, cx| {
                                                this.set_default_outbound(&tag_set);
                                                cx.notify();
                                            }),
                                        ))
                                        .children(can_delete_grp.then(|| {
                                            button_danger_ghost(
                                                SharedString::from(format!("grp-del-{}", group.id)),
                                                crate::i18n::t("删组"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.delete_policy_group(&gid_del);
                                                    cx.notify();
                                                }),
                                            )
                                        })),
                                ),
                        )
                        .children((!is_collapsed).then(|| {
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_1p5()
                                .children(members.into_iter().map(|member| {
                                    let is_sel = member == selected;
                                    let g_id = gid.clone();
                                    let m_name = member.clone();
                                    let m_lat = all_nodes_ref
                                        .iter()
                                        .find(|n| n.tag == member)
                                        .and_then(|n| n.latency_ms);
                                    div()
                                        .id(SharedString::from(format!("gm-{}-{}", g_id, m_name)))
                                        .px_2p5()
                                        .py_1()
                                        .rounded_md()
                                        .bg(if is_sel {
                                            theme::sys_blue()
                                        } else {
                                            theme::bg_pill()
                                        })
                                        .hover(|s| {
                                            s.bg(if is_sel {
                                                theme::sys_blue_hover()
                                            } else {
                                                theme::bg_pill_hover()
                                            })
                                        })
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .text_xs()
                                        .font_weight(if is_sel {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(if is_sel {
                                            theme::text_on_accent()
                                        } else {
                                            theme::text_secondary()
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.select_group_member(&g_id, &m_name);
                                            cx.notify();
                                        }))
                                        .child(member)
                                        .child(match m_lat {
                                            Some(ms) => div()
                                                .font_family(mono_font())
                                                .text_color(if is_sel {
                                                    theme::text_on_accent()
                                                } else if ms <= 80 {
                                                    theme::sys_green()
                                                } else if ms <= 180 {
                                                    theme::sys_amber()
                                                } else {
                                                    theme::sys_red()
                                                })
                                                .child(format!("{}ms", ms))
                                                .into_any_element(),
                                            None => div().into_any_element(),
                                        })
                                }))
                        }))
                })),
        )
        // 5. Surge-style 3-column compact node card grid
        .child(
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
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_secondary())
                                .child(crate::i18n::t1("全部节点 ({0})", &(nodes.len()))),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(if app.config.proxy_enabled {
                                    crate::i18n::t("点击卡片设为默认出站 · 延迟为 Clash API 真实 URL-Test")
                                } else {
                                    crate::i18n::t("点击卡片设为默认出站 · 开启代理核心后可真实 URL-Test")
                                }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2p5()
                        .children(nodes.chunks(3).map(|row_chunk| {
                            div()
                                .flex()
                                .flex_row()
                                .gap_2p5()
                                .children(row_chunk.iter().cloned().map(|node| {
                                    let is_def = node.tag == default_tag;
                                    let is_builtin = matches!(
                                        node.protocol,
                                        ProxyProtocol::Direct | ProxyProtocol::Block
                                    );
                                    let tag_click = node.tag.clone();
                                    let del_id = node.id.clone();
                                    let edit_id = node.id.clone();
                                    let copy_id = node.id.clone();
                                    let test_id = node.id.clone();

                                    let (lat_label, lat_color) = match node.latency_ms {
                                        Some(ms) if ms <= 80 => {
                                            (format!("{} ms", ms), theme::sys_green())
                                        }
                                        Some(ms) if ms <= 180 => {
                                            (format!("{} ms", ms), theme::sys_amber())
                                        }
                                        Some(ms) => (format!("{} ms", ms), theme::sys_red()),
                                        None => ("—".into(), theme::text_tertiary()),
                                    };

                                    div()
                                        .id(SharedString::from(format!("ncard-{}", node.id)))
                                        .flex_1()
                                        .p_3()
                                        .rounded_xl()
                                        .bg(if is_def {
                                            theme::bg_card_selected()
                                        } else {
                                            theme::bg_group()
                                        })
                                        .hover(|s| s.bg(theme::bg_row_hover()))
                                        .border_1()
                                        .border_color(if is_def {
                                            theme::border_focus()
                                        } else {
                                            theme::border_hairline()
                                        })
                                        .flex()
                                        .flex_col()
                                        .gap_2()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.set_default_outbound(&tag_click);
                                            cx.notify();
                                        }))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .truncate()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(theme::text_primary())
                                                        .child(node.tag),
                                                )
                                                .child(
                                                    div()
                                                        .id(SharedString::from(format!("nlat-{}", node.id)))
                                                        .px_1p5()
                                                        .py_0p5()
                                                        .rounded_sm()
                                                        .hover(|s| s.bg(theme::bg_pill()))
                                                        .font_family(mono_font())
                                                        .text_xs()
                                                        .flex_shrink_0()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(lat_color)
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            cx.stop_propagation();
                                                            this.test_single_node_latency(&test_id);
                                                            cx.notify();
                                                        }))
                                                        .child(lat_label),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_1()
                                                        .child(pill_badge(
                                                            node.protocol.short_label(),
                                                            theme::protocol_badge_colors(node.protocol).0,
                                                            theme::protocol_badge_colors(node.protocol).1,
                                                        ))
                                                        .children(node.detour.as_deref().filter(|s| !s.is_empty()).map(|d| {
                                                            pill_badge(
                                                                format!("⛓ {}", d),
                                                                theme::sys_amber(),
                                                                theme::tint_amber(),
                                                            )
                                                        }))
                                                        .children(node.network.as_deref().map(|net| {
                                                            pill_badge(
                                                                net.to_ascii_uppercase(),
                                                                theme::sys_indigo(),
                                                                theme::tint_indigo(),
                                                            )
                                                        }))
                                                        .child(pill_badge(
                                                            if node.udp { "UDP" } else { "TCP" },
                                                            if node.udp {
                                                                theme::sys_green()
                                                            } else {
                                                                theme::text_tertiary()
                                                            },
                                                            if node.udp {
                                                                theme::tint_green()
                                                            } else {
                                                                theme::bg_pill()
                                                            },
                                                        )),
                                                )
                                                .child(if !is_builtin {
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_1()
                                                        .child(button_subtle(
                                                            SharedString::from(format!(
                                                                "copy-node-{}",
                                                                node.id
                                                            )),
                                                            crate::i18n::t("复制"),
                                                            cx.listener(move |this, _, _, cx| {
                                                                cx.stop_propagation();
                                                                this.copy_node_uri(&copy_id, cx);
                                                                cx.notify();
                                                            }),
                                                        ))
                                                        .child(button_subtle(
                                                            SharedString::from(format!(
                                                                "edit-node-{}",
                                                                node.id
                                                            )),
                                                            crate::i18n::t("编辑"),
                                                            cx.listener(move |this, _, window, cx| {
                                                                cx.stop_propagation();
                                                                this.open_modal(
                                                                    ActiveModal::EditProxyNode(Some(
                                                                        edit_id.clone(),
                                                                    )),
                                                                    window,
                                                                    cx,
                                                                );
                                                                cx.notify();
                                                            }),
                                                        ))
                                                        .child(button_danger_ghost(
                                                            SharedString::from(format!(
                                                                "del-node-{}",
                                                                node.id
                                                            )),
                                                            crate::i18n::t("删"),
                                                            cx.listener(move |this, _, _, cx| {
                                                                cx.stop_propagation();
                                                                this.delete_node(&del_id);
                                                                cx.notify();
                                                            }),
                                                        ))
                                                        .into_any_element()
                                                } else {
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(crate::i18n::t("内置"))
                                                        .into_any_element()
                                                }),
                                        )
                                        .children((!is_builtin).then(|| {
                                            let bar_ratio = match node.latency_ms {
                                                Some(ms) => (ms as f32 / 350.0).clamp(0.08, 1.0),
                                                None => 0.0,
                                            };
                                            div()
                                                .w_full()
                                                .h(px(3.0))
                                                .rounded_full()
                                                .bg(theme::bg_input())
                                                .overflow_hidden()
                                                .children((bar_ratio > 0.0).then(|| {
                                                    div()
                                                        .w(relative(bar_ratio))
                                                        .h_full()
                                                        .rounded_full()
                                                        .bg(lat_color)
                                                }))
                                        }))
                                }))
                                .children(
                                    (row_chunk.len()..3)
                                        .map(|_| div().flex_1().h(px(1.0))),
                                )
                        })),
                ),
        )
}
