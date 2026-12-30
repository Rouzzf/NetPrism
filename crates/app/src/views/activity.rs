use crate::charts::throughput_chart;
use crate::clash_api::{format_bytes, format_rate};
use crate::components::{button_danger_ghost, button_subtle, inset_group, mono_font, pill_badge};
use crate::state::{ActivityProtoFilter, ActivitySortCol, ContextMenuTarget, NetPrismApp};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};

pub fn render_activity(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let query = app
        .activity_filter_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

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
                || c.process.to_ascii_lowercase().contains(&query)
                || c.host.to_ascii_lowercase().contains(&query)
                || c.rule.to_ascii_lowercase().contains(&query)
                || c.chains
                    .iter()
                    .any(|ch| ch.to_ascii_lowercase().contains(&query))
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
        .gap_4()
        // Live metrics strip
        .child(
            div()
                .flex()
                .flex_row()
                .gap_3()
                .child(metric("活跃连接", format!("{}", app.active_connections.len()), theme::sys_blue()))
                .child(metric("上行速率", format_rate(app.up_speed_bps), theme::sys_green()))
                .child(metric("下行速率", format_rate(app.down_speed_bps), theme::sys_teal()))
                .child(metric(
                    "累计流量",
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
            "实时速率曲线",
            None,
            div()
                .p_3()
                .child(throughput_chart(app.traffic_history.snapshot(), 86.0)),
        ))
        // Search & disconnect all bar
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
                                ("act-p-all", "全部", ActivityProtoFilter::All),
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
                )
                .child(button_subtle(
                    "btn-act-kill-all",
                    "全部断开",
                    cx.listener(|this, _, _, cx| {
                        this.kill_all_connections();
                        cx.notify();
                    }),
                )),
        )
        // Surge-style active connections table with right-click context menu
        .child(inset_group(
            format!("活动连接 ({})", conns.len()),
            Some(format!("右键任意连接可快捷加规则 / 断开 · Clash API {}", app.clash_controller_addr()).into()),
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
                                    "进程 / 应用 ↑"
                                } else {
                                    "进程 / 应用"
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
                                    "目标 Host:Port ↑"
                                } else {
                                    "目标 Host:Port"
                                }),
                        )
                        .child(div().w(px(54.0)).flex_shrink_0().child("协议"))
                        .child(div().w(px(130.0)).flex_shrink_0().child("命中规则"))
                        .child(div().w(px(155.0)).flex_shrink_0().child("出站链路"))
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
                                    ActivitySortCol::BytesDesc => "流量 ↓",
                                    ActivitySortCol::UpDesc => "上行 ↓",
                                    ActivitySortCol::DownDesc => "下行 ↓",
                                    _ => "流量",
                                }),
                        )
                        .child(div().w(px(48.0)).flex_shrink_0().child("操作")),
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
                                    "当前暂无活跃连接"
                                } else {
                                    "代理核心尚未启动"
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(if app.singbox_path.is_some() {
                                    "打开概览总开关启动 sing-box 后，此处将每秒实时显示全机 TCP/UDP 连接、来源进程、命中规则与出站链路。"
                                } else {
                                    "本机尚未安装 sing-box 内核（执行 brew install sing-box 后开启总开关，即可实时监控全机连接）。"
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
                                    SharedString::from(format!("kill-{}", c.id)),
                                    "断开",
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

fn metric(label: &str, value: String, color: gpui::Rgba) -> impl IntoElement {
    div()
        .flex_1()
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
                .text_xs()
                .text_color(theme::text_secondary())
                .child(label.to_string()),
        )
        .child(
            div()
                .font_family(mono_font())
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(value),
        )
}
