use crate::charts::throughput_chart;
use crate::clash_api::{format_bytes, format_rate};
use crate::components::{button_danger_ghost, button_subtle, inset_group, mono_font, pill_badge};
use crate::state::{
    ActivityProtoFilter, ActivitySortCol, ActivitySubTab, ContextMenuTarget, NetPrismApp,
};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, relative,
};

pub fn render_activity(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let sub_tab = app.activity_sub_tab;
    let query = app
        .activity_filter_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Live metrics strip
        .child(
            div()
                .flex()
                .flex_row()
                .gap_3()
                .child(metric(crate::i18n::t("活跃连接"), format!("{}", app.active_connections.len()), theme::sys_blue()))
                .child(metric(crate::i18n::t("上行速率"), format_rate(app.up_speed_bps), theme::sys_green()))
                .child(metric(crate::i18n::t("下行速率"), format_rate(app.down_speed_bps), theme::sys_teal()))
                .child(metric(
                    crate::i18n::t("累计流量"),
                    format!(
                        "↑{} ↓{}",
                        format_bytes(app.total_up_bytes),
                        format_bytes(app.total_down_bytes)
                    ),
                    theme::sys_indigo(),
                )),
        )
        // Compact live throughput waveform
        .child(inset_group(
            crate::i18n::t("实时速率曲线"),
            None,
            div()
                .p_3()
                .child(throughput_chart(app.traffic_history.snapshot(), 86.0)),
        ))
        // Sub-tab switcher: Active / History / Analytics
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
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
                        .child(act_seg_btn(
                            "act-tab-active",
                            crate::i18n::t1("活跃连接 ({0})", &(app.active_connections.len())),
                            sub_tab == ActivitySubTab::Active,
                            cx.listener(|this, _, _, cx| {
                                this.activity_sub_tab = ActivitySubTab::Active;
                                cx.notify();
                            }),
                        ))
                        .child(act_seg_btn(
                            "act-tab-history",
                            crate::i18n::t1("历史连接 ({0})", &(app.closed_connections.len())),
                            sub_tab == ActivitySubTab::History,
                            cx.listener(|this, _, _, cx| {
                                this.activity_sub_tab = ActivitySubTab::History;
                                cx.notify();
                            }),
                        ))
                        .child(act_seg_btn(
                            "act-tab-analytics",
                            crate::i18n::t("流量排行").into(),
                            sub_tab == ActivitySubTab::Analytics,
                            cx.listener(|this, _, _, cx| {
                                this.activity_sub_tab = ActivitySubTab::Analytics;
                                cx.notify();
                            }),
                        )),
                )
                .child(match sub_tab {
                    ActivitySubTab::Analytics => button_subtle(
                        "btn-act-reset-stats",
                        crate::i18n::t("重置统计"),
                        cx.listener(|this, _, _, cx| {
                            this.reset_traffic_analytics();
                            cx.notify();
                        }),
                    )
                    .into_any_element(),
                    ActivitySubTab::History => button_subtle(
                        "btn-act-clear-hist",
                        crate::i18n::t("清空历史"),
                        cx.listener(|this, _, _, cx| {
                            this.closed_connections.clear();
                            cx.notify();
                        }),
                    )
                    .into_any_element(),
                    ActivitySubTab::Active => button_subtle(
                        "btn-act-kill-all",
                        crate::i18n::t("全部断开"),
                        cx.listener(|this, _, _, cx| {
                            this.kill_all_connections();
                            cx.notify();
                        }),
                    )
                    .into_any_element(),
                }),
        )
        .child(match sub_tab {
            ActivitySubTab::Active => render_active_pane(app, &query, cx).into_any_element(),
            ActivitySubTab::History => render_history_pane(app, &query, cx).into_any_element(),
            ActivitySubTab::Analytics => render_analytics_pane(app).into_any_element(),
        })
}

fn act_seg_btn(
    id: &'static str,
    label: String,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .bg(if active {
            theme::bg_segmented_active()
        } else {
            gpui::rgba(0x00000000)
        })
        .text_xs()
        .font_weight(if active {
            FontWeight::SEMIBOLD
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

fn render_active_pane(
    app: &NetPrismApp,
    query: &str,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let proto_filter = app.activity_proto_filter;
    let sort_col = app.activity_sort;
    let mut conns: Vec<_> = app
        .active_connections
        .iter()
        .filter(|c| match proto_filter {
            ActivityProtoFilter::All => true,
            ActivityProtoFilter::Tcp => c.network.eq_ignore_ascii_case("TCP"),
            ActivityProtoFilter::Udp => c.network.eq_ignore_ascii_case("UDP"),
        })
        .filter(|c| {
            query.is_empty()
                || c.process.to_ascii_lowercase().contains(query)
                || c.host.to_ascii_lowercase().contains(query)
                || c.rule.to_ascii_lowercase().contains(query)
                || c.chains
                    .iter()
                    .any(|ch| ch.to_ascii_lowercase().contains(query))
        })
        .cloned()
        .collect();
    conns.sort_by(|a, b| match sort_col {
        ActivitySortCol::BytesDesc => (b.upload_bytes + b.download_bytes)
            .cmp(&(a.upload_bytes + a.download_bytes)),
        ActivitySortCol::UpDesc => b.upload_bytes.cmp(&a.upload_bytes),
        ActivitySortCol::DownDesc => b.download_bytes.cmp(&a.download_bytes),
        ActivitySortCol::HostAsc => a.host.cmp(&b.host),
        ActivitySortCol::ProcessAsc => a.process.cmp(&b.process),
    });

    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().child(app.activity_filter_input.clone()))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .children(
                            [
                                ("act-p-all", crate::i18n::t("全部"), ActivityProtoFilter::All),
                                ("act-p-tcp", "TCP", ActivityProtoFilter::Tcp),
                                ("act-p-udp", "UDP", ActivityProtoFilter::Udp),
                            ]
                            .into_iter()
                            .map(|(id, lbl, pf)| {
                                let active = proto_filter == pf;
                                div()
                                    .id(id)
                                    .px_2p5()
                                    .py_1()
                                    .rounded_md()
                                    .bg(if active { theme::sys_blue() } else { theme::bg_pill() })
                                    .text_xs()
                                    .text_color(if active {
                                        theme::text_on_accent()
                                    } else {
                                        theme::text_secondary()
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.activity_proto_filter = pf;
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            }),
                        ),
                ),
        )
        // Surge-style active connections table with right-click context menu
        .child(inset_group(
            crate::i18n::t1("活动连接 ({0})", &(conns.len())),
            Some(crate::i18n::t1("右键任意连接可快捷加规则 / 断开 · Clash API {0}", &(app.clash_controller_addr())).into()),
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
                        .gap_2()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_tertiary())
                        .child(
                            div()
                                .id("act-sort-proc")
                                .w(px(120.0))
                                .flex_shrink_0()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.activity_sort = ActivitySortCol::ProcessAsc;
                                    cx.notify();
                                }))
                                .child(if sort_col == ActivitySortCol::ProcessAsc {
                                    crate::i18n::t("进程 / 应用 ↑")
                                } else {
                                    crate::i18n::t("进程 / 应用")
                                }),
                        )
                        .child(
                            div()
                                .id("act-sort-host")
                                .flex_1()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.activity_sort = ActivitySortCol::HostAsc;
                                    cx.notify();
                                }))
                                .child(if sort_col == ActivitySortCol::HostAsc {
                                    crate::i18n::t("目标 Host:Port ↑")
                                } else {
                                    crate::i18n::t("目标 Host:Port")
                                }),
                        )
                        .child(div().w(px(54.0)).flex_shrink_0().child(crate::i18n::t("协议")))
                        .child(div().w(px(130.0)).flex_shrink_0().child(crate::i18n::t("命中规则")))
                        .child(div().w(px(155.0)).flex_shrink_0().child(crate::i18n::t("出站链路")))
                        .child(
                            div()
                                .id("act-sort-bytes")
                                .w(px(110.0))
                                .flex_shrink_0()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.activity_sort = match this.activity_sort {
                                        ActivitySortCol::BytesDesc => ActivitySortCol::UpDesc,
                                        ActivitySortCol::UpDesc => ActivitySortCol::DownDesc,
                                        _ => ActivitySortCol::BytesDesc,
                                    };
                                    cx.notify();
                                }))
                                .child(match sort_col {
                                    ActivitySortCol::BytesDesc => crate::i18n::t("流量 ↓"),
                                    ActivitySortCol::UpDesc => crate::i18n::t("上行 ↓"),
                                    ActivitySortCol::DownDesc => crate::i18n::t("下行 ↓"),
                                    _ => crate::i18n::t("流量"),
                                }),
                        )
                        .child(div().w(px(48.0)).flex_shrink_0().child(crate::i18n::t("操作"))),
                )
                .child(if conns.is_empty() {
                    div()
                        .p_6()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme::text_secondary())
                                .child(if app.config.proxy_enabled {
                                    crate::i18n::t("当前暂无活跃连接")
                                } else {
                                    crate::i18n::t("代理核心尚未启动")
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(if app.singbox_path.is_some() {
                                    crate::i18n::t("打开概览总开关启动 sing-box 后，此处将每秒实时显示全机 TCP/UDP 连接、来源进程、命中规则与出站链路。")
                                } else {
                                    crate::i18n::t("本机尚未安装 sing-box 内核（执行 brew install sing-box 后开启总开关，即可实时监控全机连接）。")
                                }),
                        )
                        .into_any_element()
                } else {
                    div()
                        .id("activity-conns-scroll")
                        .max_h(px(460.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .children(conns.into_iter().enumerate().map(|(i, c)| {
                            let kill_id = c.id.clone();
                            let row_id = SharedString::from(format!("act-conn-{}-{}", c.id, i));
                            let c_ctx = c.clone();
                            let chain = if c.chains.is_empty() {
                                "-".into()
                            } else {
                                c.chains.join(" → ")
                            };
                            div()
                                .id(row_id)
                                .px_3p5()
                                .py_2()
                                .border_t_1()
                                .border_color(if i == 0 {
                                    theme::bg_group()
                                } else {
                                    theme::border_hairline()
                                })
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .on_mouse_down(
                                    MouseButton::Right,
                                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                                        this.open_context_menu(
                                            ev.position,
                                            ContextMenuTarget::ActiveConn(c_ctx.clone()),
                                        );
                                        cx.notify();
                                    }),
                                )
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .text_xs()
                                .child(
                                    div()
                                        .w(px(120.0))
                                        .flex_shrink_0()
                                        .truncate()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(c.process),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .truncate()
                                        .font_family(mono_font())
                                        .text_color(theme::text_primary())
                                        .child(format!("{}:{}", c.host, c.port)),
                                )
                                .child(div().w(px(54.0)).flex_shrink_0().child(pill_badge(
                                    c.network.clone(),
                                    if c.network == "UDP" {
                                        theme::sys_green()
                                    } else {
                                        theme::sys_blue()
                                    },
                                    if c.network == "UDP" {
                                        theme::tint_green()
                                    } else {
                                        theme::tint_blue()
                                    },
                                )))
                                .child(
                                    div()
                                        .w(px(130.0))
                                        .flex_shrink_0()
                                        .truncate()
                                        .text_color(theme::text_secondary())
                                        .child(c.rule),
                                )
                                .child(
                                    div()
                                        .w(px(155.0))
                                        .flex_shrink_0()
                                        .truncate()
                                        .font_family(mono_font())
                                        .text_color(theme::sys_teal())
                                        .child(chain),
                                )
                                .child(
                                    div()
                                        .w(px(110.0))
                                        .flex_shrink_0()
                                        .font_family(mono_font())
                                        .text_color(theme::text_secondary())
                                        .child(format!(
                                            "↑{} ↓{}",
                                            format_bytes(c.upload_bytes),
                                            format_bytes(c.download_bytes)
                                        )),
                                )
                                .child(div().w(px(48.0)).flex_shrink_0().child(button_danger_ghost(
                                    SharedString::from(format!("kill-{}-{}", c.id, i)),
                                    crate::i18n::t("断开"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.kill_connection(&kill_id);
                                        cx.notify();
                                    }),
                                )))
                        }))
                        .into_any_element()
                }),
        ))
}

fn render_history_pane(
    app: &NetPrismApp,
    query: &str,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let items: Vec<_> = app
        .closed_connections
        .iter()
        .filter(|cc| {
            query.is_empty()
                || cc.conn.process.to_ascii_lowercase().contains(query)
                || cc.conn.host.to_ascii_lowercase().contains(query)
                || cc.conn.rule.to_ascii_lowercase().contains(query)
        })
        .take(250)
        .cloned()
        .collect();

    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(app.activity_filter_input.clone())
        .child(inset_group(
            crate::i18n::t1("已关闭的历史连接 ({0})", &(items.len())),
            Some(crate::i18n::t("最多保留最近 400 条 · 右键可快捷添加分流规则").into()),
            if items.is_empty() {
                div()
                    .p_6()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无历史连接记录，代理运行并有连接结束时自动归档至此。"))
                    .into_any_element()
            } else {
                div()
                    .id("activity-history-scroll")
                    .max_h(px(460.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .children(items.into_iter().enumerate().map(|(i, cc)| {
                        let c = cc.conn;
                        let c_ctx = c.clone();
                        let chain = if c.chains.is_empty() {
                            "-".into()
                        } else {
                            c.chains.join(" → ")
                        };
                        div()
                            .id(SharedString::from(format!("hist-conn-{}-{}", c.id, i)))
                            .px_3p5()
                            .py_2()
                            .border_t_1()
                            .border_color(if i == 0 {
                                theme::bg_group()
                            } else {
                                theme::border_hairline()
                            })
                            .hover(|s| s.bg(theme::bg_row_hover()))
                            .on_mouse_down(
                                MouseButton::Right,
                                cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                                    this.open_context_menu(
                                        ev.position,
                                        ContextMenuTarget::ActiveConn(c_ctx.clone()),
                                    );
                                    cx.notify();
                                }),
                            )
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .text_xs()
                            .child(
                                div()
                                    .w(px(64.0))
                                    .font_family(mono_font())
                                    .text_color(theme::text_tertiary())
                                    .child(cc.closed_at),
                            )
                            .child(
                                div()
                                    .w(px(120.0))
                                    .truncate()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::text_primary())
                                    .child(c.process),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .truncate()
                                    .font_family(mono_font())
                                    .text_color(theme::text_primary())
                                    .child(format!("{}:{}", c.host, c.port)),
                            )
                            .child(
                                div()
                                    .w(px(140.0))
                                    .truncate()
                                    .text_color(theme::sys_teal())
                                    .child(chain),
                            )
                            .child(
                                div()
                                    .w(px(110.0))
                                    .font_family(mono_font())
                                    .text_color(theme::text_secondary())
                                    .child(format!(
                                        "↑{} ↓{}",
                                        format_bytes(c.upload_bytes),
                                        format_bytes(c.download_bytes)
                                    )),
                            )
                    }))
                    .into_any_element()
            },
        ))
}

fn render_analytics_pane(app: &NetPrismApp) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(
            div()
                .flex()
                .flex_row()
                .gap_4()
                .child(div().flex_1().child(render_rank_card(
                    crate::i18n::t("Top 应用 / 进程流量"),
                    &app.traffic_by_process,
                    theme::sys_blue(),
                )))
                .child(div().flex_1().child(render_rank_card(
                    crate::i18n::t("Top 出站策略 / 节点"),
                    &app.traffic_by_outbound,
                    theme::sys_green(),
                ))),
        )
        .child(render_rank_card(
            crate::i18n::t("Top 目标域名流量"),
            &app.traffic_by_host,
            theme::sys_indigo(),
        ))
}

fn render_rank_card(
    title: &'static str,
    map: &std::collections::HashMap<String, (u64, u64, u64)>,
    accent: gpui::Rgba,
) -> impl IntoElement {
    let mut rows: Vec<(String, u64, u64, u64)> = map
        .iter()
        .map(|(k, &(u, d, cnt))| (k.clone(), u, d, cnt))
        .collect();
    rows.sort_by_key(|(_, u, d, _)| std::cmp::Reverse(u + d));
    rows.truncate(12);
    let max_bytes = rows
        .first()
        .map(|(_, u, d, _)| (u + d).max(1))
        .unwrap_or(1);

    inset_group(
        title,
        Some(crate::i18n::t1("{0} 项统计", &(map.len())).into()),
        if rows.is_empty() {
            div()
                .p_4()
                .text_xs()
                .text_color(theme::text_tertiary())
                .child(crate::i18n::t("暂无统计数据，代理产生流量后自动实时汇总。"))
                .into_any_element()
        } else {
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_2p5()
                .children(rows.into_iter().map(|(name, up, down, cnt)| {
                    let total = up + down;
                    let ratio = (total as f32 / max_bytes as f32).clamp(0.03, 1.0);
                    div()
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
                                .text_xs()
                                .child(
                                    div()
                                        .flex_1()
                                        .truncate()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(crate::i18n::t2("{0}  ({1} 连接)", &(name), &(cnt))),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_color(theme::text_secondary())
                                        .child(format!(
                                            "{} (↑{} ↓{})",
                                            format_bytes(total),
                                            format_bytes(up),
                                            format_bytes(down)
                                        )),
                                ),
                        )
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
                                        .bg(accent),
                                ),
                        )
                }))
                .into_any_element()
        },
    )
}

fn metric(label: &str, value: String, color: gpui::Rgba) -> impl IntoElement {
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
        .gap_1()
        .child(
            div()
                .truncate()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme::text_secondary())
                .child(label.to_string()),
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
