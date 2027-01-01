use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
    toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::{
    ActiveModal, CaptureBodyMode, CaptureInspectorTab, CaptureProtocolFilter, CaptureSortColumn,
    CaptureSubTab, ContextMenuTarget, NetPrismApp,
};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, relative, uniform_list,
};
use std::sync::Arc;
use netprism_mitm::{
    BreakpointAction, BreakpointPhase, CaptureProtocol, PacketRecord, WsDirection,
    compute_line_diff, matches_display_filter,
};

pub fn render_capture(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let mitm_on = app.mitm_handle.is_some();
    let sub_tab = app.capture_sub_tab;
    let bp_count = app.pending_breakpoints.len();
    let pkt_count = app.packet_store.read().map(|s| s.len()).unwrap_or(0);
    let sniffer_on = app.utun_sniffer_active;
    let proxy_on = app.config.proxy_enabled;

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Toolbar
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
                        .items_center()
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
                                .child(seg_btn(
                                    "cap-sub-packets",
                                    crate::i18n::t1("实时数据包 ({0})", &(pkt_count)),
                                    sub_tab == CaptureSubTab::Packets,
                                    cx.listener(|this, _, _, cx| {
                                        this.capture_sub_tab = CaptureSubTab::Packets;
                                        cx.notify();
                                    }),
                                ))
                                .child(seg_btn(
                                    "cap-sub-flows",
                                    crate::i18n::t("应用层会话"),
                                    sub_tab == CaptureSubTab::Flows,
                                    cx.listener(|this, _, _, cx| {
                                        this.capture_sub_tab = CaptureSubTab::Flows;
                                        cx.notify();
                                    }),
                                ))
                                .child(seg_btn(
                                    "cap-sub-repeater",
                                    "Repeater",
                                    sub_tab == CaptureSubTab::Repeater,
                                    cx.listener(|this, _, _, cx| {
                                        this.capture_sub_tab = CaptureSubTab::Repeater;
                                        cx.notify();
                                    }),
                                ))
                                .child(seg_btn(
                                    "cap-sub-bp",
                                    if bp_count > 0 {
                                        crate::i18n::t1("断点拦截 ({0} 暂停)", &(bp_count))
                                    } else {
                                        crate::i18n::t("断点拦截").into()
                                    },
                                    sub_tab == CaptureSubTab::Breakpoints,
                                    cx.listener(|this, _, _, cx| {
                                        this.capture_sub_tab = CaptureSubTab::Breakpoints;
                                        cx.notify();
                                    }),
                                ))
                                .child(seg_btn(
                                    "cap-sub-rw",
                                    crate::i18n::t1("改包与弱网 ({0})", &(app.config.rewrite_rules.len())),
                                    sub_tab == CaptureSubTab::Rewrites,
                                    cx.listener(|this, _, _, cx| {
                                        this.capture_sub_tab = CaptureSubTab::Rewrites;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(if sniffer_on {
                            pill_badge(
                                crate::i18n::t2("TUN 内核抓包 ({0}) · {1} 包", &(if app.utun_sniffer_iface.is_empty() {
                                        "utun"
                                    } else {
                                        &app.utun_sniffer_iface
                                    }), &(pkt_count)),
                                theme::sys_green(),
                                theme::tint_green(),
                            )
                        } else if proxy_on || mitm_on {
                            pill_badge(
                                crate::i18n::t2("代理流抓包{0} · {1} 包", &(if mitm_on {
                                        format!(" + MITM :{}", app.config.mitm.listen_port)
                                    } else {
                                        String::new()
                                    }), &(pkt_count)),
                                theme::sys_blue(),
                                theme::tint_blue(),
                            )
                        } else {
                            pill_badge(crate::i18n::t("等待开启代理或抓包").into(),
                                theme::text_tertiary(),
                                theme::bg_pill(),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(if app.config.mitm.capture_all_http {
                            button_primary(
                                "btn-cap-global-http",
                                crate::i18n::t("✓ 全局解密 HTTP/S"),
                                cx.listener(|this, _, _, cx| {
                                    this.toggle_capture_all_http();
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        } else {
                            button_subtle(
                                "btn-cap-global-http",
                                crate::i18n::t("全局解密 HTTP/S"),
                                cx.listener(|this, _, _, cx| {
                                    this.toggle_capture_all_http();
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        })
                        .child(button_primary(
                            "btn-cap-mitm-toggle",
                            if mitm_on { crate::i18n::t("停止抓包") } else { crate::i18n::t("启动抓包") },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_mitm();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-cap-pcap",
                            crate::i18n::t("导出 .pcap"),
                            cx.listener(|this, _, _, cx| {
                                this.export_packets_pcap(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-cap-har-import",
                            crate::i18n::t("导入 HAR"),
                            cx.listener(|this, _, _, cx| {
                                this.import_captures_har();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-cap-har",
                            crate::i18n::t("导出 HAR"),
                            cx.listener(|this, _, _, cx| {
                                this.export_captures_har(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-cap-clear",
                            crate::i18n::t("清空"),
                            cx.listener(|this, _, _, cx| {
                                this.clear_packets();
                                this.clear_captures();
                                cx.notify();
                            }),
                        )),
                ),
        )
        .children((!app.ca_trusted).then(|| {
            div()
                .px_3p5()
                .py_2()
                .rounded_xl()
                .bg(theme::tint_amber())
                .border_1()
                .border_color(theme::sys_amber())
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::sys_amber())
                        .child(crate::i18n::t("尚未信任 NetPrism Root CA 证书：HTTPS 解密抓包需先安装并信任根证书，否则浏览器/App 会拒绝握手。")),
                )
                .child(button_primary(
                    "btn-cap-trust-ca",
                    crate::i18n::t("一键安装信任 CA"),
                    cx.listener(|this, _, _, cx| {
                        this.install_ca_cert();
                        cx.notify();
                    }),
                ))
        }))
        .child(match sub_tab {
            CaptureSubTab::Packets => render_packets_wireshark_pane(app, cx).into_any_element(),
            CaptureSubTab::Flows => render_flows_pane(app, cx).into_any_element(),
            CaptureSubTab::Repeater => render_repeater_pane(app, cx).into_any_element(),
            CaptureSubTab::Breakpoints => render_breakpoints_pane(app, cx).into_any_element(),
            CaptureSubTab::Rewrites => render_rewrites_pane(app, cx).into_any_element(),
        })
}

fn render_packets_wireshark_pane(
    app: &NetPrismApp,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let filter_expr = app.wireshark_filter_input.read(cx).value().to_string();
    let all_packets = app.packet_entries();
    let total_count = all_packets.len();
    let cnt_tcp = all_packets.iter().filter(|p| p.l4_proto.eq_ignore_ascii_case("TCP")).count();
    let cnt_udp = all_packets.iter().filter(|p| p.l4_proto.eq_ignore_ascii_case("UDP")).count();
    let cnt_tls = all_packets.iter().filter(|p| matches!(p.app_proto.as_str(), "TLS" | "HTTPS")).count();
    let cnt_dns = all_packets.iter().filter(|p| p.app_proto == "DNS" || p.dst_port == 53).count();
    let cnt_quic = all_packets.iter().filter(|p| p.app_proto == "QUIC").count();
    let cnt_http = all_packets.iter().filter(|p| matches!(p.app_proto.as_str(), "HTTP" | "HTTPS")).count();
    let cnt_err = all_packets.iter().filter(|p| p.is_error).count();
    let filtered: Vec<PacketRecord> = all_packets
        .into_iter()
        .filter(|p| matches_display_filter(p, &filter_expr))
        .collect();
    let matched_count = filtered.len();

    let selected = app
        .selected_packet_id
        .and_then(|id| filtered.iter().find(|p| p.id == id).cloned())
        .or_else(|| filtered.first().cloned());
    let selected_pkt_id = selected.as_ref().map(|s| s.id);
    let filtered_arc = Arc::new(filtered);
    let pkt_app_entity = cx.entity().clone();

    let paused = app.wireshark_paused;
    let cur_filter_norm = filter_expr.trim().to_ascii_lowercase();

    div()
        .flex()
        .flex_col()
        .gap_3()
        // Wireshark Display Filter Bar
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().child(app.wireshark_filter_input.clone()))
                        .child(if let Some(sel) = selected.clone() {
                            let sid = sel.id;
                            let showing = app.follow_stream_packet_id == Some(sid);
                            button_subtle(
                                "btn-ws-follow-stream",
                                if showing { crate::i18n::t("关闭追踪") } else { "Follow Stream" },
                                cx.listener(move |this, _, _, cx| {
                                    this.follow_stream_packet_id =
                                        if this.follow_stream_packet_id == Some(sid) {
                                            None
                                        } else {
                                            Some(sid)
                                        };
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .child(button_subtle(
                            "btn-ws-pause",
                            if paused { crate::i18n::t("继续抓包") } else { crate::i18n::t("暂停视图") },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_wireshark_pause();
                                cx.notify();
                            }),
                        ))
                        .child(pill_badge(
                            crate::i18n::t2("{0}/{1} 显示", &(matched_count), &(total_count)),
                            if paused {
                                theme::sys_amber()
                            } else {
                                theme::text_secondary()
                            },
                            if paused {
                                theme::tint_amber()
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
                        .items_center()
                        .gap_1p5()
                        .child(ws_filter_chip("wsf-all", crate::i18n::t1("全部 ({0})", &(total_count)), "", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-tcp", format!("TCP ({})", cnt_tcp), "tcp", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-udp", format!("UDP ({})", cnt_udp), "udp", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-tls", format!("TLS ({})", cnt_tls), "tls", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-dns", format!("DNS ({})", cnt_dns), "dns", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-quic", format!("QUIC ({})", cnt_quic), "quic", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-http", format!("HTTP ({})", cnt_http), "http", &cur_filter_norm, cx))
                        .child(ws_filter_chip("wsf-err", crate::i18n::t1("错误 ({0})", &(cnt_err)), "error", &cur_filter_norm, cx))
                        .child(
                            div()
                                .ml_2()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("支持 && / || / !（如 dns || tls、!dns && tcp）· 右键任意行可追踪/筛选")),
                        ),
                ),
        )
        // Pane 1: Wireshark Packet List Table
        .child(
            div()
                .w_full()
                .h(px(320.0))
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_col()
                .overflow_hidden()
                // Header
                .child(
                    div()
                        .px_2p5()
                        .py_1p5()
                        .bg(theme::bg_topbar())
                        .border_b_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_secondary())
                        .overflow_hidden()
                        .child(div().w(px(46.0)).flex_shrink_0().whitespace_nowrap().child("No."))
                        .child(div().w(px(98.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("时间")))
                        .child(div().w(px(120.0)).flex_shrink_0().whitespace_nowrap().truncate().child(crate::i18n::t("应用 (App)")))
                        .child(div().w(px(132.0)).flex_shrink_0().whitespace_nowrap().truncate().child(crate::i18n::t("源地址 (Src)")))
                        .child(div().w(px(195.0)).flex_shrink_0().whitespace_nowrap().truncate().child(crate::i18n::t("目标域名 / IP (Dst)")))
                        .child(div().w(px(62.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("协议")))
                        .child(div().w(px(66.0)).flex_shrink_0().whitespace_nowrap().child(crate::i18n::t("长度")))
                        .child(div().flex_1().min_w_0().whitespace_nowrap().truncate().child(crate::i18n::t("出站链路 / 摘要 (Info)"))),
                )
                .child(if filtered_arc.is_empty() {
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .p_6()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme::text_secondary())
                                .child(if total_count == 0 {
                                    crate::i18n::t("尚未捕获到数据包")
                                } else {
                                    crate::i18n::t("当前显示过滤器无匹配数据包")
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(if total_count == 0 {
                                    crate::i18n::t("开启左上角「代理总开关」(虚拟网卡 TUN) 或点击右上角「启动抓包」，即可实时查看所有应用的 IP、域名、协议分层与原始字节。安装 root Helper 后将自动启用 utun 内核级原始抓包。")
                                } else {
                                    crate::i18n::t("尝试清空显示过滤器或点击上方「全部」按钮。")
                                }),
                        )
                        .into_any_element()
                } else {
                    let rows = Arc::clone(&filtered_arc);
                    let ent = pkt_app_entity.clone();
                    uniform_list("wireshark-packet-list", rows.len(), move |range, _window, _cx| {
                        range
                            .map(|ix| {
                                let pkt = &rows[ix];
                                let is_sel = selected_pkt_id == Some(pkt.id);
                                let pkt_id = pkt.id;
                                let row_bg = if is_sel {
                                    theme::bg_card_selected()
                                } else {
                                    packet_row_tint(pkt)
                                };
                                let (proto_fg, proto_bg) = packet_proto_colors(pkt);
                                let ts_str = format_pkt_timestamp(pkt.timestamp_ms);
                                let dst_main = pkt.display_destination();
                                let src_main = pkt.display_source();
                                let info_line = if !pkt.rule_chain.is_empty() {
                                    format!("[{}] {}", pkt.rule_chain, pkt.info)
                                } else {
                                    pkt.info.clone()
                                };
                                let pkt_ctx = pkt.clone();
                                let ent_click = ent.clone();
                                let ent_rclick = ent.clone();

                                div()
                                    .id(SharedString::from(format!("pkt-row-{}", pkt.id)))
                                    .w_full()
                                    .h(px(28.0))
                                    .px_2p5()
                                    .bg(row_bg)
                                    .border_b_1()
                                    .border_color(theme::border_subtle())
                                    .border_l_2()
                                    .border_color(if is_sel {
                                        theme::sys_blue()
                                    } else {
                                        theme::border_subtle()
                                    })
                                    .hover(|s| s.bg(theme::bg_row_hover()))
                                    .cursor_pointer()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .overflow_hidden()
                                    .text_xs()
                                    .on_click(move |_, _, cx| {
                                        ent_click.update(cx, |this, cx| {
                                            this.selected_packet_id = Some(pkt_id);
                                            cx.notify();
                                        });
                                    })
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        move |ev: &gpui::MouseDownEvent, _, cx| {
                                            let pkt_c = pkt_ctx.clone();
                                            ent_rclick.update(cx, |this, cx| {
                                                this.selected_packet_id = Some(pkt_id);
                                                this.open_context_menu(
                                                    ev.position,
                                                    ContextMenuTarget::PacketRecord(pkt_c),
                                                );
                                                cx.notify();
                                            });
                                        },
                                    )
                                    .child(
                                        div()
                                            .w(px(46.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_family(mono_font())
                                            .text_color(theme::text_tertiary())
                                            .child(pkt.id.to_string()),
                                    )
                                    .child(
                                        div()
                                            .w(px(98.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_family(mono_font())
                                            .text_color(theme::text_secondary())
                                            .child(ts_str),
                                    )
                                    .child(
                                        div()
                                            .w(px(120.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::text_primary())
                                            .child(pkt.process_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .w(px(132.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_family(mono_font())
                                            .text_color(theme::text_secondary())
                                            .child(src_main),
                                    )
                                    .child(
                                        div()
                                            .w(px(195.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_family(mono_font())
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::text_primary())
                                            .child(dst_main),
                                    )
                                    .child(
                                        div()
                                            .w(px(62.0))
                                            .flex_shrink_0()
                                            .overflow_hidden()
                                            .child(pill_badge(
                                                pkt.app_proto.clone(),
                                                proto_fg,
                                                proto_bg,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w(px(66.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_family(mono_font())
                                            .text_color(theme::text_secondary())
                                            .child(format!("{} B", pkt.length)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .whitespace_nowrap()
                                            .truncate()
                                            .font_family(mono_font())
                                            .text_color(if pkt.is_error {
                                                theme::sys_red()
                                            } else {
                                                theme::text_secondary()
                                            })
                                            .child(info_line),
                                    )
                            })
                            .collect()
                    })
                    .w_full()
                    .flex_1()
                    .into_any_element()
                }),
        )
        // Pane 2 & 3: Bottom Split — Protocol Dissection Tree + 16-Byte Hex/ASCII Dump
        .child(
            div()
                .w_full()
                .h(px(268.0))
                .flex()
                .flex_row()
                .gap_3()
                // Bottom-Left: Protocol Dissection Tree
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .px_3()
                                .py_2()
                                .bg(theme::bg_topbar())
                                .border_b_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_primary())
                                        .child(crate::i18n::t("分层协议解析树 (Protocol Dissection)")),
                                )
                                .child(if let Some(p) = &selected {
                                    div()
                                        .text_xs()
                                        .font_family(mono_font())
                                        .text_color(theme::text_tertiary())
                                        .child(format!("Frame #{} · {}", p.id, p.source))
                                        .into_any_element()
                                } else {
                                    div().into_any_element()
                                }),
                        )
                        .child(match &selected {
                            None => div()
                                .p_4()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("点击上方任意数据包查看 L3/L4/L7 协议分层详情与应用归属。"))
                                .into_any_element(),
                            Some(pkt) => div()
                                .id("wireshark-dissect-tree")
                                .flex_1()
                                .overflow_y_scroll()
                                .p_2p5()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .children(pkt.layers.iter().enumerate().map(|(li, layer)| {
                                    div()
                                        .rounded_lg()
                                        .border_1()
                                        .border_color(theme::border_subtle())
                                        .bg(theme::bg_input())
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .px_2p5()
                                                .py_1()
                                                .bg(theme::bg_topbar())
                                                .border_b_1()
                                                .border_color(theme::border_subtle())
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::sys_blue())
                                                .child(format!("▾ {}", layer.name)),
                                        )
                                        .child(
                                            div()
                                                .p_2()
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .children(layer.fields.iter().enumerate().map(
                                                    |(fi, (k, v))| {
                                                        let copy_kv = format!("{}: {}", k, v);
                                                        div()
                                                            .id(SharedString::from(format!(
                                                                "ws-field-{}-{}-{}",
                                                                pkt.id, li, fi
                                                            )))
                                                            .px_1p5()
                                                            .py_0p5()
                                                            .rounded_sm()
                                                            .hover(|s| {
                                                                s.bg(theme::bg_row_hover())
                                                            })
                                                            .cursor_pointer()
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.copy_text(
                                                                        copy_kv.clone(),
                                                                        crate::i18n::t("协议字段"),
                                                                        cx,
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(kv_line(k, v.clone()))
                                                    },
                                                )),
                                        )
                                }))
                                .into_any_element(),
                        }),
                )
                // Bottom-Right: Wireshark 16-Byte Hex + ASCII Dump
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .px_3()
                                .py_1p5()
                                .bg(theme::bg_topbar())
                                .border_b_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_primary())
                                        .child(match &selected {
                                            Some(p) => crate::i18n::t1("原始字节 Hex + ASCII ({0} B)", &(p.raw_ip_bytes.len())),
                                            None => crate::i18n::t("原始字节 Hex + ASCII").into(),
                                        }),
                                )
                                .child(if let Some(p) = &selected {
                                    let hex_txt =
                                        format_wireshark_hex_dump(&p.raw_ip_bytes, 1024);
                                    button_subtle(
                                        "btn-ws-copy-hex",
                                        crate::i18n::t("复制 Hex"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.copy_text(hex_txt.clone(), crate::i18n::t("Hex 字节流"), cx);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                } else {
                                    div().into_any_element()
                                }),
                        )
                        .child(match &selected {
                            None => div()
                                .p_4()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("暂无选中的数据包。"))
                                .into_any_element(),
                            Some(p) => {
                                let dump = format_wireshark_hex_dump(&p.raw_ip_bytes, 1024);
                                div()
                                    .id("wireshark-hex-pane")
                                    .flex_1()
                                    .overflow_y_scroll()
                                    .p_2p5()
                                    .bg(theme::bg_input())
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_primary())
                                    .child(dump)
                                    .into_any_element()
                            }
                        }),
                ),
        )
        // Optional Follow Stream Drawer (5-tuple chronological conversation)
        .children(app.follow_stream_packet_id.and_then(|fid| {
            let all = app.packet_entries();
            let target = all.iter().find(|p| p.id == fid)?.clone();
            let mut stream_pkts: Vec<PacketRecord> = all
                .into_iter()
                .filter(|p| {
                    let fwd = p.src_ip == target.src_ip
                        && p.src_port == target.src_port
                        && p.dst_ip == target.dst_ip
                        && p.dst_port == target.dst_port;
                    let rev = p.src_ip == target.dst_ip
                        && p.src_port == target.dst_port
                        && p.dst_ip == target.src_ip
                        && p.dst_port == target.src_port;
                    fwd || rev
                })
                .collect();
            stream_pkts.reverse();
            let title = format!(
                "Follow Stream · {} ({})  {} ⇄ {}",
                target.process_name,
                target.app_proto,
                target.display_source(),
                target.display_destination()
            );
            Some(inset_group(
                title,
                Some(crate::i18n::t1("共 {0} 个同五元组数据包（按时间顺序拼接）", &(stream_pkts.len())).into()),
                div()
                    .id("ws-follow-stream-scroll")
                    .max_h(px(220.0))
                    .overflow_y_scroll()
                    .p_3()
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .children(stream_pkts.into_iter().map(|sp| {
                        let is_out = sp.src_ip == target.src_ip && sp.src_port == target.src_port;
                        let payload_preview = extract_stream_payload_preview(&sp.raw_ip_bytes);
                        div()
                            .p_2()
                            .rounded_md()
                            .bg(if is_out { theme::tint_blue() } else { theme::tint_green() })
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_primary())
                                    .child(format!(
                                        "[#{} {}] {} ({} B)  {}",
                                        sp.id,
                                        format_pkt_timestamp(sp.timestamp_ms),
                                        if is_out { "→ OUT" } else { "← IN " },
                                        sp.length,
                                        sp.info
                                    )),
                            )
                            .children((!payload_preview.is_empty()).then(|| {
                                div()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(theme::bg_input())
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(payload_preview)
                            }))
                    })),
            ))
        }))
}

fn ws_filter_chip(
    id: &'static str,
    label: impl Into<SharedString>,
    expr: &'static str,
    current_norm: &str,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let active = current_norm == expr;
    div()
        .id(id)
        .px_2()
        .py_0p5()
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
        .on_click(cx.listener(move |this, _, _, cx| {
            this.set_wireshark_quick_filter(expr, cx);
            cx.notify();
        }))
        .child(label.into())
}

fn packet_row_tint(pkt: &PacketRecord) -> gpui::Rgba {
    if pkt.is_error {
        return theme::pkt_row_error();
    }
    match pkt.app_proto.as_str() {
        "DNS" => theme::pkt_row_dns(),
        "TLS" | "HTTPS" => theme::pkt_row_tls(),
        "QUIC" => theme::pkt_row_quic(),
        "UDP" => theme::pkt_row_udp(),
        _ => theme::pkt_row_tcp(),
    }
}

fn packet_proto_colors(pkt: &PacketRecord) -> (gpui::Rgba, gpui::Rgba) {
    if pkt.is_error {
        return (theme::sys_red(), theme::tint_red());
    }
    match pkt.app_proto.as_str() {
        "DNS" => (theme::sys_amber(), theme::tint_amber()),
        "TLS" | "HTTPS" => (theme::sys_indigo(), theme::tint_indigo()),
        "QUIC" => (theme::sys_teal(), theme::tint_teal()),
        "UDP" => (theme::sys_green(), theme::tint_green()),
        _ => (theme::sys_blue(), theme::tint_blue()),
    }
}

fn format_pkt_timestamp(ts_ms: i64) -> String {
    use chrono::{Local, TimeZone};
    Local
        .timestamp_millis_opt(ts_ms)
        .single()
        .map(|dt| dt.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "--:--:--.---".into())
}

fn extract_stream_payload_preview(raw_ip: &[u8]) -> String {
    if raw_ip.is_empty() {
        return String::new();
    }
    let version = raw_ip[0] >> 4;
    let (l4_proto, l4) = match version {
        4 if raw_ip.len() >= 20 => {
            let ihl = ((raw_ip[0] & 0x0f) as usize) * 4;
            if ihl < 20 || raw_ip.len() < ihl {
                return String::new();
            }
            (raw_ip[9], &raw_ip[ihl..])
        }
        6 if raw_ip.len() >= 40 => (raw_ip[6], &raw_ip[40..]),
        _ => return String::new(),
    };
    let payload = match l4_proto {
        6 if l4.len() >= 20 => {
            let doff = ((l4[12] >> 4) as usize) * 4;
            if doff >= 20 && l4.len() > doff {
                &l4[doff..]
            } else {
                &[]
            }
        }
        17 if l4.len() > 8 => &l4[8..],
        _ => &[],
    };
    if payload.is_empty() {
        return String::new();
    }
    let slice = &payload[..payload.len().min(320)];
    let text: String = slice
        .iter()
        .map(|&b| {
            if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    if payload.len() > 320 {
        format!("{} ...", text.trim())
    } else {
        text.trim().to_string()
    }
}

fn format_wireshark_hex_dump(data: &[u8], max_bytes: usize) -> String {
    if data.is_empty() {
        return crate::i18n::t("(空)").into();
    }
    let slice = &data[..data.len().min(max_bytes)];
    let mut lines = Vec::new();
    for (i, chunk) in slice.chunks(16).enumerate() {
        let hex_parts: Vec<String> = chunk.iter().map(|b| format!("{:02x}", b)).collect();
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if (0x20..=0x7e).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(format!("{:04x}  {:<47}  {}", i * 16, hex_parts.join(" "), ascii));
    }
    if data.len() > max_bytes {
        lines.push(crate::i18n::t2("... (共 {0} 字节，已显示前 {1} 字节)", &(data.len()), &(max_bytes)));
    }
    lines.join("\n")
}

fn render_flows_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let filter = app
        .capture_filter_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    let all_captured = app.captured_entries();
    let count_all = all_captured.len();
    let count_http = all_captured
        .iter()
        .filter(|e| {
            matches!(
                e.protocol,
                CaptureProtocol::Http | CaptureProtocol::Https | CaptureProtocol::Http2
            )
        })
        .count();
    let count_ws = all_captured
        .iter()
        .filter(|e| e.protocol == CaptureProtocol::WebSocket)
        .count();
    let count_tcp = all_captured
        .iter()
        .filter(|e| e.protocol == CaptureProtocol::Tcp)
        .count();
    let count_udp = all_captured
        .iter()
        .filter(|e| e.protocol == CaptureProtocol::Udp)
        .count();
    let count_dns = all_captured
        .iter()
        .filter(|e| e.protocol == CaptureProtocol::Dns)
        .count();

    // Aggregate host tree stats before applying the active tree host filter.
    let mut host_map: std::collections::BTreeMap<String, (usize, bool)> =
        std::collections::BTreeMap::new();
    for e in &all_captured {
        let entry = host_map.entry(e.host.clone()).or_insert((0, false));
        entry.0 += 1;
        if e.status >= 400 {
            entry.1 = true;
        }
    }
    let mut host_tree: Vec<(String, usize, bool)> = host_map
        .into_iter()
        .map(|(h, (c, err))| (h, c, err))
        .collect();
    host_tree.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let pfilter = app.capture_proto_filter;
    let tree_mode = app.capture_tree_mode;
    let tree_host = app.capture_tree_host.clone();
    let slow_threshold = app.config.mitm.slow_threshold_ms.max(100);
    let mut entries: Vec<_> = all_captured
        .into_iter()
        .filter(|e| {
            tree_host
                .as_deref()
                .map(|h| e.host == h)
                .unwrap_or(true)
        })
        .filter(|e| match pfilter {
            CaptureProtocolFilter::All => true,
            CaptureProtocolFilter::Http => matches!(
                e.protocol,
                CaptureProtocol::Http | CaptureProtocol::Https | CaptureProtocol::Http2
            ),
            CaptureProtocolFilter::WebSocket => e.protocol == CaptureProtocol::WebSocket,
            CaptureProtocolFilter::Tcp => e.protocol == CaptureProtocol::Tcp,
            CaptureProtocolFilter::Udp => e.protocol == CaptureProtocol::Udp,
            CaptureProtocolFilter::Dns => e.protocol == CaptureProtocol::Dns,
        })
        .filter(|e| {
            filter.is_empty()
                || e.host.to_ascii_lowercase().contains(&filter)
                || e.path.to_ascii_lowercase().contains(&filter)
                || e.method.to_ascii_lowercase().contains(&filter)
                || e.protocol.label().to_ascii_lowercase().contains(&filter)
                || e.status.to_string().contains(&filter)
                || e.process_name
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains(&filter))
                    .unwrap_or(false)
        })
        .collect();

    let sort_col = app.capture_sort_col;
    let sort_asc = app.capture_sort_asc;
    entries.sort_by(|a, b| {
        let ord = match sort_col {
            CaptureSortColumn::Id => a.id.cmp(&b.id),
            CaptureSortColumn::Method => a.method.cmp(&b.method),
            CaptureSortColumn::Status => a.status.cmp(&b.status),
            CaptureSortColumn::Host => a.host.cmp(&b.host).then_with(|| a.path.cmp(&b.path)),
            CaptureSortColumn::Process => a
                .process_name
                .as_deref()
                .unwrap_or("")
                .cmp(b.process_name.as_deref().unwrap_or("")),
            CaptureSortColumn::Size => (a.req_body_len + a.resp_body_len)
                .cmp(&(b.req_body_len + b.resp_body_len)),
            CaptureSortColumn::Duration => a.duration_ms.cmp(&b.duration_ms),
        };
        if sort_asc { ord } else { ord.reverse() }
    });

    let max_dur_ms = entries
        .iter()
        .map(|e| e.duration_ms)
        .max()
        .unwrap_or(1)
        .max(1);

    let selected = app
        .selected_capture_id
        .and_then(|id| entries.iter().find(|e| e.id == id).cloned())
        .or_else(|| entries.first().cloned());
    let selected_flow_id = selected.as_ref().map(|s| s.id);
    let flow_app_entity = cx.entity().clone();
    let entries_arc = Arc::new(entries);

    let ins_tab = app.capture_inspector_tab;
    let ratio = app.capture_split_ratio.clamp(0.30, 0.75);
    let dragging = app.dragging_capture_split;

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
                .child(div().flex_1().child(app.capture_filter_input.clone()))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(proto_chip("pf-all", crate::i18n::t1("全部 {0}", &(count_all)), CaptureProtocolFilter::All, pfilter, cx))
                        .child(proto_chip("pf-http", format!("HTTP/S {}", count_http), CaptureProtocolFilter::Http, pfilter, cx))
                        .child(proto_chip("pf-ws", format!("WS {}", count_ws), CaptureProtocolFilter::WebSocket, pfilter, cx))
                        .child(proto_chip("pf-tcp", format!("TCP {}", count_tcp), CaptureProtocolFilter::Tcp, pfilter, cx))
                        .child(proto_chip("pf-udp", format!("UDP {}", count_udp), CaptureProtocolFilter::Udp, pfilter, cx))
                        .child(proto_chip("pf-dns", format!("DNS {}", count_dns), CaptureProtocolFilter::Dns, pfilter, cx))
                        .child(if tree_mode {
                            button_primary(
                                "btn-cap-tree-toggle",
                                crate::i18n::t("✓ 域名树"),
                                cx.listener(|this, _, _, cx| {
                                    this.capture_tree_mode = false;
                                    this.capture_tree_host = None;
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        } else {
                            button_subtle(
                                "btn-cap-tree-toggle",
                                crate::i18n::t("域名树"),
                                cx.listener(|this, _, _, cx| {
                                    this.capture_tree_mode = true;
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        }),
                ),
        )
        .child(
            div()
                .w_full()
                .h(px(580.0))
                .flex()
                .flex_row()
                .items_stretch()
                .children(tree_mode.then(|| {
                    let active_h = tree_host.clone();
                    div()
                        .id("capture-domain-tree")
                        .w(px(196.0))
                        .h_full()
                        .mr_2()
                        .p_2()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .id("tree-host-all")
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(if active_h.is_none() {
                                    theme::bg_card_selected()
                                } else {
                                    theme::bg_group()
                                })
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.capture_tree_host = None;
                                    cx.notify();
                                }))
                                .child(crate::i18n::t1("全部域名 ({0})", &(count_all))),
                        )
                        .children(host_tree.into_iter().take(80).map(|(h, cnt, has_err)| {
                            let is_active = active_h.as_deref() == Some(h.as_str());
                            let h_click = h.clone();
                            div()
                                .id(SharedString::from(format!("tree-h-{}", h)))
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(if is_active {
                                    theme::bg_card_selected()
                                } else {
                                    theme::bg_group()
                                })
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.capture_tree_host = Some(h_click.clone());
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .truncate()
                                        .text_color(if has_err {
                                            theme::sys_red()
                                        } else {
                                            theme::text_secondary()
                                        })
                                        .child(h),
                                )
                                .child(
                                    div()
                                        .text_color(theme::text_tertiary())
                                        .child(cnt.to_string()),
                                )
                        }))
                }))
                // Remaining horizontal space hosts [flow table | splitter | inspector]
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .flex()
                        .flex_row()
                        .items_stretch()
                        // Left sortable scrollable flow table
                        .child(
                    div()
                        .w(relative(ratio))
                        .min_w(px(260.0))
                        .h_full()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        // Table header row (clickable to sort)
                        .child(
                            div()
                                .px_2p5()
                                .py_2()
                                .bg(theme::bg_topbar())
                                .border_b_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_secondary())
                                .child(sort_hdr("#", px(36.0), CaptureSortColumn::Id, sort_col, sort_asc, cx))
                                .child(sort_hdr(crate::i18n::t("方法"), px(56.0), CaptureSortColumn::Method, sort_col, sort_asc, cx))
                                .child(sort_hdr(crate::i18n::t("状态"), px(52.0), CaptureSortColumn::Status, sort_col, sort_asc, cx))
                                .child(
                                    div()
                                        .id("sort-host")
                                        .flex_1()
                                        .min_w(px(100.0))
                                        .whitespace_nowrap()
                                        .truncate()
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_capture_sort(CaptureSortColumn::Host);
                                            cx.notify();
                                        }))
                                        .child(format!(
                                            "Host / Path{}",
                                            sort_arrow(CaptureSortColumn::Host, sort_col, sort_asc)
                                        )),
                                )
                                .child(sort_hdr(crate::i18n::t("进程"), px(72.0), CaptureSortColumn::Process, sort_col, sort_asc, cx))
                                .child(sort_hdr(crate::i18n::t("体积"), px(60.0), CaptureSortColumn::Size, sort_col, sort_asc, cx))
                                .child(sort_hdr(crate::i18n::t("耗时"), px(58.0), CaptureSortColumn::Duration, sort_col, sort_asc, cx)),
                        )
                        // Virtualized scrollable rows (all retained entries)
                        .child(if entries_arc.is_empty() {
                            div()
                                .p_5()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("暂无捕获流量。启动抓包或打开代理核心后，所有 HTTP/HTTPS/H2/WebSocket、原始 TCP、UDP 与 DNS 流量将实时显示在此。"))
                                .into_any_element()
                        } else {
                            let rows = Arc::clone(&entries_arc);
                            let ent = flow_app_entity.clone();
                            uniform_list("capture-flows-scroll", rows.len(), move |range, _window, _cx| {
                                range
                                    .map(|i| {
                                        let item = &rows[i];
                                        let id = item.id;
                                        let item_ctx = item.clone();
                                        let is_sel = selected_flow_id == Some(id);
                                        let st_color = if item.status >= 400 {
                                            theme::sys_red()
                                        } else if item.status == 101 {
                                            theme::sys_indigo()
                                        } else if item.rewritten {
                                            theme::sys_amber()
                                        } else {
                                            theme::sys_green()
                                        };
                                        let total_bytes = item.req_body_len + item.resp_body_len;
                                        let size_txt = if total_bytes >= 1024 {
                                            format!("{:.1}K", total_bytes as f64 / 1024.0)
                                        } else {
                                            format!("{}B", total_bytes)
                                        };
                                        let proc_txt = item
                                            .process_name
                                            .clone()
                                            .unwrap_or_else(|| "-".into());
                                        let method_colors = |m: &str| match m {
                                            "GET" => (theme::sys_blue(), theme::tint_blue()),
                                            "POST" => (theme::sys_green(), theme::tint_green()),
                                            "PUT" | "PATCH" => (theme::sys_amber(), theme::tint_amber()),
                                            "DELETE" => (theme::sys_red(), theme::tint_red()),
                                            _ => (theme::text_secondary(), theme::bg_pill()),
                                        };
                                        let (proto_label, p_fg, p_bg) = match item.protocol {
                                            CaptureProtocol::Http => {
                                                let (fg, bg) = method_colors(&item.method);
                                                (item.method.as_str(), fg, bg)
                                            }
                                            CaptureProtocol::Https => {
                                                let (fg, bg) = method_colors(&item.method);
                                                (item.method.as_str(), fg, bg)
                                            }
                                            CaptureProtocol::Http2 => ("H2", theme::sys_indigo(), theme::tint_indigo()),
                                            CaptureProtocol::WebSocket => ("WS", theme::sys_indigo(), theme::tint_indigo()),
                                            CaptureProtocol::Tcp => ("TCP", theme::sys_teal(), theme::tint_teal()),
                                            CaptureProtocol::Udp => ("UDP", theme::sys_green(), theme::tint_green()),
                                            CaptureProtocol::Dns => ("DNS", theme::sys_amber(), theme::tint_amber()),
                                        };
                                        let dur_ratio = (item.duration_ms as f32 / max_dur_ms as f32).clamp(0.06, 1.0);
                                        let status_display = if item.status == 0
                                            && matches!(item.protocol, CaptureProtocol::Tcp | CaptureProtocol::Udp)
                                        {
                                            "—".into()
                                        } else {
                                            format!("{}{}", item.status, if item.rewritten { "*" } else { "" })
                                        };
                                        let ent_click = ent.clone();
                                        let ent_rclick = ent.clone();

                                        div()
                                            .id(SharedString::from(format!("flow-{}", id)))
                                            .w_full()
                                            .h(px(36.0))
                                            .px_2p5()
                                            .border_t_1()
                                            .border_color(if i == 0 {
                                                theme::bg_group()
                                            } else {
                                                theme::border_hairline()
                                            })
                                            .border_l_2()
                                            .border_color(if is_sel {
                                                theme::sys_blue()
                                            } else {
                                                theme::border_subtle()
                                            })
                                            .bg(if is_sel {
                                                theme::bg_card_selected()
                                            } else if item.status >= 500 {
                                                theme::tint_red()
                                            } else if item.status >= 400 {
                                                theme::tint_amber()
                                            } else if item.rewritten {
                                                theme::tint_indigo()
                                            } else if item.duration_ms >= slow_threshold {
                                                theme::tint_amber()
                                            } else {
                                                theme::bg_group()
                                            })
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .cursor_pointer()
                                            .on_click(move |_, _, cx| {
                                                ent_click.update(cx, |this, cx| {
                                                    this.selected_capture_id = Some(id);
                                                    cx.notify();
                                                });
                                            })
                                            .on_mouse_down(
                                                MouseButton::Right,
                                                move |ev: &gpui::MouseDownEvent, _, cx| {
                                                    let item_c = item_ctx.clone();
                                                    ent_rclick.update(cx, |this, cx| {
                                                        this.selected_capture_id = Some(id);
                                                        this.open_context_menu(
                                                            ev.position,
                                                            ContextMenuTarget::CaptureFlow(item_c),
                                                        );
                                                        cx.notify();
                                                    });
                                                },
                                            )
                                            .child(
                                                div()
                                                    .w(px(36.0))
                                                    .flex_shrink_0()
                                                    .whitespace_nowrap()
                                                    .text_color(theme::text_tertiary())
                                                    .child(format!("{}", item.id)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(56.0))
                                                    .flex_shrink_0()
                                                    .overflow_hidden()
                                                    .child(pill_badge(proto_label, p_fg, p_bg)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(52.0))
                                                    .flex_shrink_0()
                                                    .whitespace_nowrap()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(st_color)
                                                    .child(status_display),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(100.0))
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .truncate()
                                                    .text_color(theme::text_primary())
                                                    .child(format!("{}{}", item.host, item.path)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(72.0))
                                                    .flex_shrink_0()
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .truncate()
                                                    .text_color(theme::text_tertiary())
                                                    .child(proc_txt),
                                            )
                                            .child(
                                                div()
                                                    .w(px(60.0))
                                                    .flex_shrink_0()
                                                    .whitespace_nowrap()
                                                    .text_color(theme::text_secondary())
                                                    .child(size_txt),
                                            )
                                            .child(
                                                div()
                                                    .w(px(58.0))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_0p5()
                                                    .child(
                                                        div()
                                                            .whitespace_nowrap()
                                                            .text_color(theme::text_tertiary())
                                                            .child(format!("{}ms", item.duration_ms)),
                                                    )
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .h(px(3.0))
                                                            .rounded_full()
                                                            .bg(theme::bg_input())
                                                            .overflow_hidden()
                                                            .child(
                                                                div()
                                                                    .w(relative(dur_ratio))
                                                                    .h_full()
                                                                    .rounded_full()
                                                                    .bg(if item.duration_ms >= 500 {
                                                                        theme::sys_amber()
                                                                    } else {
                                                                        theme::sys_teal()
                                                                    }),
                                                            ),
                                                    ),
                                            )
                                    })
                                    .collect()
                            })
                            .w_full()
                            .flex_1()
                            .into_any_element()
                        }),
                )
                // Draggable split-pane divider
                .child(
                    div()
                        .id("capture-split-divider")
                        .w(px(10.0))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_col_resize()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.dragging_capture_split = true;
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .w(px(2.0))
                                .h(px(36.0))
                                .rounded_full()
                                .bg(if dragging {
                                    theme::sys_blue()
                                } else {
                                    theme::border_hairline()
                                }),
                        ),
                )
                // Right 6-tab Inspector (adds WS Frames + JSON Syntax Highlighting)
                .child(
                    div()
                        .flex_1()
                        .min_w(px(260.0))
                        .h_full()
                        .rounded_xl()
                        .bg(theme::bg_group())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .px_2()
                                .py_1p5()
                                .border_b_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap_1()
                                        .child(seg_btn(
                                            "ins-sum",
                                            crate::i18n::t("概览"),
                                            ins_tab == CaptureInspectorTab::Summary,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::Summary;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-params",
                                            crate::i18n::t("参数/Cookie"),
                                            ins_tab == CaptureInspectorTab::ParamsCookies,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::ParamsCookies;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-reqh",
                                            crate::i18n::t("请求头"),
                                            ins_tab == CaptureInspectorTab::ReqHeaders,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::ReqHeaders;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-resph",
                                            crate::i18n::t("响应头"),
                                            ins_tab == CaptureInspectorTab::RespHeaders,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::RespHeaders;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-body",
                                            "Body",
                                            ins_tab == CaptureInspectorTab::Body,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::Body;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-ws",
                                            selected
                                                .as_ref()
                                                .filter(|s| !s.ws_frames.is_empty())
                                                .map(|s| crate::i18n::t1("数据帧({0})", &(s.ws_frames.len())))
                                                .unwrap_or_else(|| crate::i18n::t("数据帧").into()),
                                            ins_tab == CaptureInspectorTab::WsFrames,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::WsFrames;
                                                cx.notify();
                                            }),
                                        ))
                                        .child(seg_btn(
                                            "ins-hex",
                                            "Hex",
                                            ins_tab == CaptureInspectorTab::Hex,
                                            cx.listener(|this, _, _, cx| {
                                                this.capture_inspector_tab =
                                                    CaptureInspectorTab::Hex;
                                                cx.notify();
                                            }),
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap_1()
                                        .children(selected.clone().map(|sel_for_rep| {
                                            button_subtle(
                                                "btn-ins-to-repeater",
                                                crate::i18n::t("送入 Repeater"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.send_capture_to_repeater(&sel_for_rep, cx);
                                                    cx.notify();
                                                }),
                                            )
                                        }))
                                        .child(button_subtle(
                                            "btn-ins-replay",
                                            crate::i18n::t("重放"),
                                            cx.listener(|this, _, _, cx| {
                                                this.replay_selected_capture();
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            "btn-ins-curl",
                                            "cURL",
                                            cx.listener(|this, _, _, cx| {
                                                this.copy_selected_curl(cx);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            "btn-ins-fetch",
                                            "Fetch",
                                            cx.listener(|this, _, _, cx| {
                                                this.copy_selected_fetch(cx);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(button_subtle(
                                            "btn-ins-python",
                                            "Python",
                                            cx.listener(|this, _, _, cx| {
                                                this.copy_selected_python(cx);
                                                cx.notify();
                                            }),
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .id("capture-inspector-scroll")
                                .flex_1()
                                .overflow_y_scroll()
                                .child(match selected {
                                    None => div()
                                        .p_5()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(crate::i18n::t("从左侧选择一条请求查看详情。"))
                                        .into_any_element(),
                                    Some(item) => {
                                        let url_copy = format!(
                                            "{}://{}{}",
                                            item.scheme, item.host, item.path
                                        );
                                        let body_copy = item.resp_body_preview.clone();
                                        let body_copy2 = item.resp_body_preview.clone();
                                        match ins_tab {
                                            CaptureInspectorTab::Summary => div()
                                                .p_3p5()
                                                .flex()
                                                .flex_col()
                                                .gap_2()
                                                .child(kv_line(
                                                    "URL",
                                                    format!("{} {}", item.method, url_copy),
                                                ))
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_2()
                                                        .text_xs()
                                                        .child(
                                                            div()
                                                                .w(px(120.0))
                                                                .flex_shrink_0()
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(theme::text_secondary())
                                                                .child(crate::i18n::t("协议版本")),
                                                        )
                                                        .child(pill_badge(
                                                            item.http_version.clone(),
                                                            if item.http_version == "HTTP/2" {
                                                                theme::sys_indigo()
                                                            } else {
                                                                theme::sys_blue()
                                                            },
                                                            if item.http_version == "HTTP/2" {
                                                                theme::tint_indigo()
                                                            } else {
                                                                theme::tint_blue()
                                                            },
                                                        )),
                                                )
                                                .child(kv_line(
                                                    "Content-Type",
                                                    item.resp_headers
                                                        .iter()
                                                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                                                        .map(|(_, v)| v.clone())
                                                        .unwrap_or_else(|| "-".into()),
                                                ))
                                                .child(kv_line(crate::i18n::t("状态码"), format!("{}", item.status)))
                                                .child(kv_line(crate::i18n::t("耗时"), format!("{} ms", item.duration_ms)))
                                                .child(kv_line(
                                                    crate::i18n::t("来源进程"),
                                                    item.process_name
                                                        .clone()
                                                        .unwrap_or_else(|| crate::i18n::t("未识别").into()),
                                                ))
                                                .child(kv_line(
                                                    crate::i18n::t("体积"),
                                                    format!(
                                                        "Req {} B / Resp {} B",
                                                        item.req_body_len, item.resp_body_len
                                                    ),
                                                ))
                                                .child(kv_line(
                                                    crate::i18n::t("命中规则"),
                                                    item.matched_rule
                                                        .clone()
                                                        .unwrap_or_else(|| crate::i18n::t("无").into()),
                                                ))
                                                .child(
                                                    div()
                                                        .pt_1()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(icon(IconKind::Copy, 12.0, theme::text_tertiary()))
                                                        .child(button_subtle(
                                                            "btn-copy-url",
                                                            crate::i18n::t("复制 URL"),
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.copy_text(
                                                                    url_copy.clone(),
                                                                    "URL",
                                                                    cx,
                                                                );
                                                                cx.notify();
                                                            }),
                                                        ))
                                                        .child(button_subtle(
                                                            "btn-copy-body",
                                                            crate::i18n::t("复制响应 Body"),
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.copy_text(
                                                                    body_copy.clone(),
                                                                    crate::i18n::t("响应 Body"),
                                                                    cx,
                                                                );
                                                                cx.notify();
                                                            }),
                                                        )),
                                                )
                                                .into_any_element(),
                                            CaptureInspectorTab::ParamsCookies => {
                                                render_params_cookies_pane(&item, cx)
                                                    .into_any_element()
                                            }
                                            CaptureInspectorTab::ReqHeaders => {
                                                render_headers_list("req", &item.req_headers, cx)
                                                    .into_any_element()
                                            }
                                            CaptureInspectorTab::RespHeaders => {
                                                render_headers_list("resp", &item.resp_headers, cx)
                                                    .into_any_element()
                                            }
                                            CaptureInspectorTab::Body => {
                                                let bmode = app.capture_body_mode;
                                                let raw_http = format!(
                                                    "{} {} {}\n{}\n\n{}",
                                                    item.method,
                                                    item.path,
                                                    item.http_version,
                                                    item.req_headers
                                                        .iter()
                                                        .map(|(k, v)| format!("{}: {}", k, v))
                                                        .collect::<Vec<_>>()
                                                        .join("\n"),
                                                    item.req_body_preview
                                                );
                                                let active_text = match bmode {
                                                    CaptureBodyMode::Response => {
                                                        item.resp_body_preview.clone()
                                                    }
                                                    CaptureBodyMode::Request => {
                                                        item.req_body_preview.clone()
                                                    }
                                                    CaptureBodyMode::RawHttp => raw_http,
                                                    CaptureBodyMode::Sse => {
                                                        let events = netprism_mitm::parse_sse_events(
                                                            &item.resp_body_preview,
                                                        );
                                                        if events.is_empty() {
                                                            crate::i18n::t("未检测到 SSE (event:/data:) 流式事件块").into()
                                                        } else {
                                                            events
                                                                .into_iter()
                                                                .enumerate()
                                                                .map(|(idx, ev)| {
                                                                    format!(
                                                                        "── Event #{} [{}]{} ──\n{}",
                                                                        idx + 1,
                                                                        ev.event,
                                                                        ev.id
                                                                            .map(|i| format!(" (id={})", i))
                                                                            .unwrap_or_default(),
                                                                        ev.pretty_json.unwrap_or(ev.data)
                                                                    )
                                                                })
                                                                .collect::<Vec<_>>()
                                                                .join("\n\n")
                                                        }
                                                    }
                                                    CaptureBodyMode::Protobuf => {
                                                        let raw_bytes = item
                                                            .spilled_resp_path
                                                            .as_deref()
                                                            .and_then(|p| std::fs::read(p).ok())
                                                            .unwrap_or_else(|| {
                                                                item.resp_body_preview
                                                                    .as_bytes()
                                                                    .to_vec()
                                                            });
                                                        netprism_mitm::decode_grpc_or_protobuf(
                                                            &raw_bytes,
                                                        )
                                                        .unwrap_or_else(|| {
                                                            crate::i18n::t("非有效 gRPC / Protobuf Wire Format 载荷").into()
                                                        })
                                                    }
                                                };
                                                let pretty_on = app.capture_body_pretty;
                                                let display_text = if pretty_on
                                                    && matches!(
                                                        bmode,
                                                        CaptureBodyMode::Response
                                                            | CaptureBodyMode::Request
                                                    ) {
                                                    serde_json::from_str::<serde_json::Value>(
                                                        active_text.trim(),
                                                    )
                                                    .ok()
                                                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
                                                    .unwrap_or_else(|| active_text.clone())
                                                } else {
                                                    active_text.clone()
                                                };
                                                let bq = app
                                                    .capture_body_search_input
                                                    .read(cx)
                                                    .value()
                                                    .trim()
                                                    .to_ascii_lowercase();
                                                let (final_text, hit_cnt) = if bq.is_empty() {
                                                    (display_text.clone(), 0usize)
                                                } else {
                                                    let matched: Vec<&str> = display_text
                                                        .lines()
                                                        .filter(|l| l.to_ascii_lowercase().contains(&bq))
                                                        .collect();
                                                    let c = matched.len();
                                                    (
                                                        if c == 0 {
                                                            crate::i18n::t1("未找到匹配「{0}」的行", &(bq))
                                                        } else {
                                                            matched.join("\n")
                                                        },
                                                        c,
                                                    )
                                                };
                                                let copy_active = display_text.clone();
                                                let _ = body_copy2;
                                                div()
                                                    .p_3p5()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_2()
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
                                                                    .p(px(2.0))
                                                                    .rounded_md()
                                                                    .bg(theme::bg_segmented_track())
                                                                    .border_1()
                                                                    .border_color(theme::border_hairline())
                                                                    .flex()
                                                                    .flex_row()
                                                                    .gap_1()
                                                                    .child(seg_btn(
                                                                        "bm-resp",
                                                                        crate::i18n::t("响应 Body"),
                                                                        bmode == CaptureBodyMode::Response,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Response;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(seg_btn(
                                                                        "bm-req",
                                                                        crate::i18n::t("请求 Body"),
                                                                        bmode == CaptureBodyMode::Request,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Request;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(seg_btn(
                                                                        "bm-raw",
                                                                        "Raw HTTP",
                                                                        bmode == CaptureBodyMode::RawHttp,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::RawHttp;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(seg_btn(
                                                                        "bm-sse",
                                                                        "SSE",
                                                                        bmode == CaptureBodyMode::Sse,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Sse;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(seg_btn(
                                                                        "bm-pb",
                                                                        "Protobuf",
                                                                        bmode == CaptureBodyMode::Protobuf,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Protobuf;
                                                                            cx.notify();
                                                                        }),
                                                                    )),
                                                            )
                                                            .child(
                                                                div()
                                                                    .flex()
                                                                    .flex_row()
                                                                    .items_center()
                                                                    .gap_1p5()
                                                                    .child(button_subtle(
                                                                        "btn-body-pretty",
                                                                        if pretty_on {
                                                                            crate::i18n::t("✓ 美化 JSON")
                                                                        } else {
                                                                            crate::i18n::t("原始文本")
                                                                        },
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_pretty =
                                                                                !this.capture_body_pretty;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(button_subtle(
                                                                        "btn-body-copy-all",
                                                                        crate::i18n::t("复制内容"),
                                                                        cx.listener(move |this, _, _, cx| {
                                                                            this.copy_text(
                                                                                copy_active.clone(),
                                                                                crate::i18n::t("报文内容"),
                                                                                cx,
                                                                            );
                                                                            cx.notify();
                                                                        }),
                                                                    )),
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
                                                                    .flex_1()
                                                                    .child(app.capture_body_search_input.clone()),
                                                            )
                                                            .children((!bq.is_empty()).then(|| {
                                                                pill_badge(
                                                                    crate::i18n::t1("{0} 行命中", &(hit_cnt)),
                                                                    if hit_cnt > 0 {
                                                                        theme::sys_green()
                                                                    } else {
                                                                        theme::sys_amber()
                                                                    },
                                                                    if hit_cnt > 0 {
                                                                        theme::tint_green()
                                                                    } else {
                                                                        theme::tint_amber()
                                                                    },
                                                                )
                                                            })),
                                                    )
                                                    .child(render_highlighted_body(
                                                        &final_text,
                                                        cx,
                                                    ))
                                                    .into_any_element()
                                            }
                                            CaptureInspectorTab::WsFrames => {
                                                if item.ws_frames.is_empty() {
                                                    div()
                                                        .p_4()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(crate::i18n::t("暂无原始帧记录（WebSocket、SOCKS5 TCP/UDP 及 DNS 会话将自动记录双向数据包）。"))
                                                        .into_any_element()
                                                } else {
                                                    div()
                                                        .p_3()
                                                        .flex()
                                                        .flex_col()
                                                        .gap_1p5()
                                                        .children(item.ws_frames.iter().map(|f| {
                                                            let is_c2s = f.direction == WsDirection::ClientToServer;
                                                            let txt = f.payload_preview.clone();
                                                            div()
                                                                .id(SharedString::from(format!("wsf-{}", f.id)))
                                                                .p_2()
                                                                .rounded_md()
                                                                .bg(theme::bg_input())
                                                                .border_1()
                                                                .border_color(theme::border_hairline())
                                                                .flex()
                                                                .flex_col()
                                                                .gap_1()
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                                    this.copy_text(txt.clone(), crate::i18n::t("WS 帧"), cx);
                                                                    cx.notify();
                                                                }))
                                                                .child(
                                                                    div()
                                                                        .flex()
                                                                        .flex_row()
                                                                        .items_center()
                                                                        .gap_2()
                                                                        .child(pill_badge(
                                                                            f.direction.label(),
                                                                            if is_c2s {
                                                                                theme::sys_blue()
                                                                            } else {
                                                                                theme::sys_green()
                                                                            },
                                                                            if is_c2s {
                                                                                theme::tint_blue()
                                                                            } else {
                                                                                theme::tint_green()
                                                                            },
                                                                        ))
                                                                        .child(pill_badge(
                                                                            f.opcode.clone(),
                                                                            theme::sys_indigo(),
                                                                            theme::tint_indigo(),
                                                                        ))
                                                                        .child(
                                                                            div()
                                                                                .font_family(mono_font())
                                                                                .text_xs()
                                                                                .text_color(theme::text_tertiary())
                                                                                .child(format!("{} B", f.size_bytes)),
                                                                        ),
                                                                )
                                                                .child(
                                                                    div()
                                                                        .font_family(mono_font())
                                                                        .text_xs()
                                                                        .text_color(theme::text_primary())
                                                                        .child(f.payload_preview.clone()),
                                                                )
                                                        }))
                                                        .into_any_element()
                                                }
                                            }
                                            CaptureInspectorTab::Hex => {
                                                let is_req = app.capture_body_mode
                                                    == CaptureBodyMode::Request;
                                                let src_bytes = if is_req {
                                                    item.req_body_preview.as_bytes()
                                                } else {
                                                    item.resp_body_preview.as_bytes()
                                                };
                                                let hex = format_wireshark_hex_dump(src_bytes, 1024);
                                                let hex_copy = hex.clone();
                                                div()
                                                    .p_3p5()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_2()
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
                                                                    .gap_2()
                                                                    .child(seg_btn(
                                                                        "hex-mode-resp",
                                                                        crate::i18n::t("响应字节"),
                                                                        !is_req,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Response;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(seg_btn(
                                                                        "hex-mode-req",
                                                                        crate::i18n::t("请求字节"),
                                                                        is_req,
                                                                        cx.listener(|this, _, _, cx| {
                                                                            this.capture_body_mode =
                                                                                CaptureBodyMode::Request;
                                                                            cx.notify();
                                                                        }),
                                                                    ))
                                                                    .child(
                                                                        div()
                                                                            .text_xs()
                                                                            .text_color(theme::text_tertiary())
                                                                            .child(crate::i18n::t1("{0} B (前 1024 B)", &(src_bytes.len()))),
                                                                    ),
                                                            )
                                                            .child(button_subtle(
                                                                "btn-flow-copy-hex",
                                                                crate::i18n::t("复制 Hex"),
                                                                cx.listener(move |this, _, _, cx| {
                                                                    this.copy_text(
                                                                        hex_copy.clone(),
                                                                        crate::i18n::t("Hex 字节流"),
                                                                        cx,
                                                                    );
                                                                    cx.notify();
                                                                }),
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .p_2p5()
                                                            .rounded_md()
                                                            .bg(theme::bg_input())
                                                            .font_family(mono_font())
                                                            .text_xs()
                                                            .text_color(theme::text_secondary())
                                                            .child(hex),
                                                    )
                                                    .into_any_element()
                                            }
                                        }
                                    }
                                }),
                        ),
                ),
                ),
        )
}

fn render_breakpoints_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let pending = app.pending_breakpoints.clone();
    let rules = app.config.breakpoint_rules.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t1("当前暂停等待处理的请求 ({0})", &(pending.len())),
            Some(crate::i18n::t("Request 阶段支持真实改写 Path / Header / Body 并转发至上游").into()),
            if pending.is_empty() {
                div()
                    .p_4()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无挂起的断点请求。在下方添加匹配规则并启动抓包后，命中的请求将在此暂停等待处理。"))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .children(pending.into_iter().enumerate().map(|(i, p)| {
                        let id_cont = p.id;
                        let id_mod_req = p.id;
                        let id_mod_resp = p.id;
                        let id_abort = p.id;
                        let is_req_phase = p.phase == BreakpointPhase::Request;

                        div()
                            .p_3p5()
                            .border_t_1()
                            .border_color(if i == 0 {
                                theme::bg_group()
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
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .child(pill_badge(
                                                p.phase.label(),
                                                theme::sys_amber(),
                                                theme::tint_amber(),
                                            ))
                                            .child(
                                                div()
                                                    .font_family(mono_font())
                                                    .text_sm()
                                                    .text_color(theme::text_primary())
                                                    .child(format!(
                                                        "{} {}://{}{}",
                                                        p.method, p.scheme, p.host, p.path
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(crate::i18n::t1("命中: {0}", &(p.rule_name))),
                                    ),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("bp-preview-{}", p.id)))
                                    .max_h(px(140.0))
                                    .overflow_y_scroll()
                                    .p_2()
                                    .rounded_lg()
                                    .bg(theme::bg_input())
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .font_family(mono_font())
                                    .text_xs()
                                    .child(
                                        div()
                                            .text_color(theme::text_tertiary())
                                            .child(
                                                p.headers
                                                    .iter()
                                                    .take(8)
                                                    .map(|(k, v)| format!("{}: {}", k, v))
                                                    .collect::<Vec<_>>()
                                                    .join("\n"),
                                            ),
                                    )
                                    .children((!p.body_preview.trim().is_empty()).then(|| {
                                        div()
                                            .pt_1()
                                            .border_t_1()
                                            .border_color(theme::border_subtle())
                                            .text_color(theme::text_primary())
                                            .child(p.body_preview.clone())
                                    })),
                            )
                            // Only mount shared TextField entities inside the first pending breakpoint
                            // to prevent duplicate GPUI element IDs when multiple breakpoints pause together.
                            .children((i == 0).then(|| {
                                if is_req_phase {
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap_2()
                                                .child(div().flex_1().min_w_0().child(app.bp_req_path_input.clone()))
                                                .child(div().flex_1().min_w_0().child(app.bp_req_header_input.clone())),
                                        )
                                        .child(app.bp_req_body_input.clone())
                                        .child(app.bp_override_body_input.clone())
                                        .into_any_element()
                                } else {
                                    app.bp_override_body_input.clone().into_any_element()
                                }
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(if is_req_phase {
                                        button_primary(
                                            SharedString::from(format!("bp-mod-req-{}", p.id)),
                                            crate::i18n::t("改写请求转发上游"),
                                            cx.listener(move |this, _, _, cx| {
                                                this.resolve_breakpoint_modify_request(
                                                    id_mod_req,
                                                    cx,
                                                );
                                                cx.notify();
                                            }),
                                        )
                                        .into_any_element()
                                    } else {
                                        div().into_any_element()
                                    })
                                    .child(button_subtle(
                                        SharedString::from(format!("bp-mod-{}", p.id)),
                                        crate::i18n::t("伪造响应 200"),
                                        cx.listener(move |this, _, _, cx| {
                                            let body = this
                                                .bp_override_body_input
                                                .read(cx)
                                                .value()
                                                .to_string();
                                            this.resolve_breakpoint(
                                                id_mod_resp,
                                                BreakpointAction::ModifyResponse {
                                                    status: 200,
                                                    body,
                                                },
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        SharedString::from(format!("bp-cont-{}", p.id)),
                                        crate::i18n::t("放行原请求"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.resolve_breakpoint(
                                                id_cont,
                                                BreakpointAction::Continue,
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_danger_ghost(
                                        SharedString::from(format!("bp-abort-{}", p.id)),
                                        crate::i18n::t("拦截 403"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.resolve_breakpoint(
                                                id_abort,
                                                BreakpointAction::Abort403,
                                            );
                                            cx.notify();
                                        }),
                                    )),
                            )
                    }))
                    .into_any_element()
            },
        ))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("配置匹配规则后，命中的 HTTP/HTTPS 请求将暂停等待人工处理")),
                )
                .child(button_primary(
                    "btn-open-add-bp-modal",
                    crate::i18n::t("+ 新增断点规则"),
                    cx.listener(|this, _, window, cx| {
                        this.open_modal(ActiveModal::AddBreakpointRule, window, cx);
                        cx.notify();
                    }),
                )),
        )
        .child(inset_group(
            crate::i18n::t1("断点规则列表 ({0})", &(rules.len())),
            None,
            div()
                .flex()
                .flex_col()
                .children(rules.into_iter().enumerate().map(|(i, rule)| {
                    let id_sw = rule.id.clone();
                    let id_del = rule.id.clone();
                    div()
                        .px_3p5()
                        .py_2()
                        .border_t_1()
                        .border_color(if i == 0 {
                            theme::bg_group()
                        } else {
                            theme::border_hairline()
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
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
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme::text_primary())
                                                .child(rule.name),
                                        )
                                        .child(pill_badge(
                                            if rule.break_response { "RESP" } else { "REQ" },
                                            theme::sys_amber(),
                                            theme::tint_amber(),
                                        )),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(format!(
                                            "host: {}  ·  path: {}",
                                            if rule.host_contains.is_empty() {
                                                "*"
                                            } else {
                                                &rule.host_contains
                                            },
                                            if rule.path_contains.is_empty() {
                                                "*"
                                            } else {
                                                &rule.path_contains
                                            }
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(toggle_switch(
                                    SharedString::from(format!("bp-sw-{}", rule.id)),
                                    rule.enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_breakpoint_rule(&id_sw);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_danger_ghost(
                                    SharedString::from(format!("bp-del-{}", rule.id)),
                                    crate::i18n::t("删除"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.delete_breakpoint_rule(&id_del);
                                        cx.notify();
                                    }),
                                )),
                        )
                })),
        ))
}

fn render_repeater_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cur_method = app.rep_method.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("HTTP Repeater 请求编辑器 (Burp-Style)"),
            Some(crate::i18n::t("直接修改 Method / URL / Header / Body 并重发，支持对比上一次响应 Diff").into()),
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
                        .gap_1p5()
                        .children(["GET", "POST", "PUT", "DELETE", "PATCH"].into_iter().map(|m| {
                            let active = cur_method == m;
                            if active {
                                button_primary(
                                    SharedString::from(format!("rep-m-{}", m)),
                                    m,
                                    cx.listener(move |this, _, _, cx| {
                                        this.rep_method = m.to_string();
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            } else {
                                button_subtle(
                                    SharedString::from(format!("rep-m-{}", m)),
                                    m,
                                    cx.listener(move |this, _, _, cx| {
                                        this.rep_method = m.to_string();
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            }
                        }))
                        .child(div().flex_1().child(app.rep_url_input.clone()))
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
                                    "sw-rep-proxy",
                                    app.rep_via_proxy,
                                    cx.listener(|this, _, _, cx| {
                                        this.rep_via_proxy = !this.rep_via_proxy;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_primary(
                            "btn-rep-send",
                            if app.rep_running { crate::i18n::t("发送中...") } else { crate::i18n::t("发送请求") },
                            cx.listener(|this, _, _, cx| {
                                this.send_repeater_now(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(app.rep_headers_input.clone())
                .child(app.rep_body_input.clone()),
        ))
        .child(inset_group(
            crate::i18n::t("响应结果与对比 (Response & Diff)"),
            Some(crate::i18n::t("与上次响应自动保留快照，可一键切换逐行 Diff").into()),
            div()
                .p_3p5()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(match &app.rep_response {
                    None => div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("在上方编辑请求后点击「发送请求」，或在「应用层会话」中点击「送入 Repeater」。"))
                        .into_any_element(),
                    Some(Err(e)) => div()
                        .p_3()
                        .rounded_lg()
                        .bg(theme::tint_red())
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("请求失败: {0}", &(e)))
                        .into_any_element(),
                    Some(Ok(resp)) => {
                        let status_ok = (200..400).contains(&resp.status);
                        let diff_mode = app.rep_diff_mode;
                        let body_copy = resp.body.clone();
                        let hdr_str = resp
                            .headers
                            .iter()
                            .map(|(k, v)| format!("{}: {}", k, v))
                            .collect::<Vec<_>>()
                            .join("\n");
                        div()
                            .flex()
                            .flex_col()
                            .gap_2p5()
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
                                            .gap_2()
                                            .child(pill_badge(
                                                format!("HTTP {}", resp.status),
                                                if status_ok { theme::sys_green() } else { theme::sys_red() },
                                                if status_ok { theme::tint_green() } else { theme::tint_red() },
                                            ))
                                            .child(pill_badge(
                                                format!("{} ms", resp.duration_ms),
                                                theme::text_secondary(),
                                                theme::bg_pill(),
                                            ))
                                            .child(pill_badge(
                                                format!("{} B", resp.size_bytes),
                                                theme::text_secondary(),
                                                theme::bg_pill(),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .gap_1p5()
                                            .child(button_subtle(
                                                "btn-rep-diff-toggle",
                                                if diff_mode { crate::i18n::t("显示 Body") } else { crate::i18n::t("对比上次 Diff") },
                                                cx.listener(|this, _, _, cx| {
                                                    this.rep_diff_mode = !this.rep_diff_mode;
                                                    cx.notify();
                                                }),
                                            ))
                                            .child(button_subtle(
                                                "btn-rep-copy-body",
                                                crate::i18n::t("复制 Body"),
                                                cx.listener(move |this, _, _, cx| {
                                                    this.copy_text(body_copy.clone(), crate::i18n::t("响应体"), cx);
                                                    cx.notify();
                                                }),
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .p_2()
                                    .rounded_lg()
                                    .bg(theme::bg_input())
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_tertiary())
                                    .child(hdr_str),
                            )
                            .child(if diff_mode {
                                let prev = app.rep_prev_body.as_deref().unwrap_or("");
                                let lines = compute_line_diff(prev, &resp.body);
                                div()
                                    .id("rep-diff-scroll")
                                    .max_h(px(300.0))
                                    .overflow_y_scroll()
                                    .rounded_lg()
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .flex()
                                    .flex_col()
                                    .children(lines.into_iter().map(|l| {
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
                            } else {
                                div()
                                    .id("rep-body-scroll")
                                    .max_h(px(300.0))
                                    .overflow_y_scroll()
                                    .p_2p5()
                                    .rounded_lg()
                                    .bg(theme::bg_input())
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_primary())
                                    .child(resp.body.clone())
                                    .into_any_element()
                            })
                            .into_any_element()
                    }
                }),
        ))
}

fn render_rewrites_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let rules = app.config.rewrite_rules.clone();
    let chaos = app.config.chaos.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Network Conditioning / Chaos Engine
        .child(inset_group(
            crate::i18n::t("弱网 / 混沌模拟 (Network Conditioning)"),
            Some(crate::i18n::t("在抓包 / MITM 层注入延迟、限速与丢包，前端 / App / 接口联调神器").into()),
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
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(pill_badge(
                                    if chaos.enabled {
                                        crate::i18n::t3("运行中 · +{0}ms · {1}KB/s · {2}%", &(chaos.delay_ms), &(chaos.bandwidth_kbps), &(chaos.drop_percent))
                                    } else {
                                        crate::i18n::t("正常网络 (未注入)").into()
                                    },
                                    if chaos.enabled { theme::sys_amber() } else { theme::sys_green() },
                                    if chaos.enabled { theme::tint_amber() } else { theme::tint_green() },
                                ))
                                .child(button_subtle(
                                    "chaos-p-normal",
                                    crate::i18n::t("正常"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_chaos_preset(false, 0, 0, 0, crate::i18n::t("正常网络"), cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "chaos-p-4g",
                                    crate::i18n::t("弱 4G (+120ms)"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_chaos_preset(true, 120, 1024, 0, crate::i18n::t("弱 4G"), cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "chaos-p-3g",
                                    crate::i18n::t("3G 慢网 (+350ms)"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_chaos_preset(true, 350, 256, 2, crate::i18n::t("3G 慢网"), cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "chaos-p-loss",
                                    crate::i18n::t("高丢包 (15%)"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_chaos_preset(true, 200, 0, 15, crate::i18n::t("高丢包"), cx);
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(toggle_switch(
                            "sw-chaos-enable",
                            chaos.enabled,
                            cx.listener(|this, _, _, cx| {
                                this.toggle_chaos();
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
                        .child(div().flex_1().child(app.chaos_host_input.clone()))
                        .child(div().w(px(100.0)).child(app.chaos_delay_input.clone()))
                        .child(div().w(px(120.0)).child(app.chaos_bw_input.clone()))
                        .child(div().w(px(100.0)).child(app.chaos_drop_input.clone()))
                        .child(button_primary(
                            "btn-chaos-apply",
                            crate::i18n::t("应用参数"),
                            cx.listener(|this, _, _, cx| {
                                this.apply_chaos_inputs(cx);
                                cx.notify();
                            }),
                        )),
                ),
        ))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("支持 Header 改写、Map Local、Map Remote、Body 替换与 Surge 风格改写脚本")),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(if app.config.rewrite_enabled {
                                            theme::sys_green()
                                        } else {
                                            theme::text_secondary()
                                        })
                                        .child(if app.config.rewrite_enabled {
                                            crate::i18n::t("全局改包: ON")
                                        } else {
                                            crate::i18n::t("全局改包: OFF")
                                        }),
                                )
                                .child(toggle_switch(
                                    "rw-global-switch",
                                    app.config.rewrite_enabled,
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_rewrite_global();
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_primary(
                            "btn-open-add-rw-modal",
                            crate::i18n::t("+ 新增改包规则"),
                            cx.listener(|this, _, window, cx| {
                                this.open_modal(ActiveModal::EditRewriteRule(None), window, cx);
                                cx.notify();
                            }),
                        )),
                ),
        )
        .child(inset_group(
            crate::i18n::t1("改包规则列表 ({0})", &(rules.len())),
            Some(if app.config.rewrite_enabled {
                crate::i18n::t("全局改包开关: ON").into()
            } else {
                crate::i18n::t("全局改包开关: OFF（可在顶部一键开启）").into()
            }),
            div()
                .flex()
                .flex_col()
                .children(rules.into_iter().enumerate().map(|(i, rule)| {
                    let rid_edit = rule.id.clone();
                    let rid_sw = rule.id.clone();
                    let rid_del = rule.id.clone();
                    let is_script = rule.script.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
                    let is_mock_file = rule.map_local_file.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
                    let is_mock = rule.map_local_status.is_some();
                    let is_remote = rule.map_remote_url.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
                    let is_replace = rule.body_replace_from.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
                    let is_url_re = rule.url_regex.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
                    let (badge_txt, badge_fg, badge_bg) = if is_script {
                        ("SCRIPT", theme::sys_blue(), theme::tint_blue())
                    } else if is_mock_file {
                        ("MAP-LOCAL FILE", theme::sys_amber(), theme::tint_amber())
                    } else if is_mock {
                        ("MAP-LOCAL", theme::sys_amber(), theme::tint_amber())
                    } else if is_remote {
                        ("MAP-REMOTE", theme::sys_teal(), theme::tint_teal())
                    } else if is_url_re {
                        if rule.reject {
                            ("URL-REJECT", theme::sys_red(), theme::tint_red())
                        } else {
                            ("URL-REDIRECT", theme::sys_indigo(), theme::tint_indigo())
                        }
                    } else if is_replace {
                        ("BODY-REPLACE", theme::sys_green(), theme::tint_green())
                    } else {
                        ("HEADER", theme::sys_indigo(), theme::tint_indigo())
                    };
                    let detail_preview = if let Some(fp) = rule.map_local_file.as_deref().filter(|s| !s.trim().is_empty()) {
                        Some(crate::i18n::t1("文件映射: {0}", &(fp)))
                    } else if let Some(sc) = rule.script.as_deref().filter(|s| !s.trim().is_empty()) {
                        Some(sc.to_string())
                    } else if let Some(ur) = rule.url_regex.as_deref().filter(|s| !s.trim().is_empty()) {
                        Some(match rule.url_redirect.as_deref().filter(|s| !s.trim().is_empty()) {
                            Some(to) => crate::i18n::t2("正则 {0} → {1}", &(ur), &(to)),
                            None => crate::i18n::t1("正则拦截 {0}", &(ur)),
                        })
                    } else if !rule.add_request_headers.is_empty() || !rule.add_response_headers.is_empty() {
                        Some(format!(
                            "Headers: +{} Req / +{} Resp",
                            rule.add_request_headers.len(),
                            rule.add_response_headers.len()
                        ))
                    } else {
                        None
                    };

                    div()
                        .px_3p5()
                        .py_2p5()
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
                        .justify_between()
                        .gap_3()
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
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme::text_primary())
                                                .child(rule.name),
                                        )
                                        .child(pill_badge(badge_txt, badge_fg, badge_bg)),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(format!(
                                            "host: {}  ·  path: {}",
                                            if rule.host_contains.is_empty() {
                                                "*"
                                            } else {
                                                &rule.host_contains
                                            },
                                            if rule.path_contains.is_empty() {
                                                "*"
                                            } else {
                                                &rule.path_contains
                                            }
                                        )),
                                )
                                .child(match detail_preview {
                                    Some(sc) if !sc.trim().is_empty() => div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::sys_teal())
                                        .child(sc)
                                        .into_any_element(),
                                    _ => div().into_any_element(),
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(button_subtle(
                                    SharedString::from(format!("rw-edit-{}", rule.id)),
                                    crate::i18n::t("编辑"),
                                    cx.listener(move |this, _, window, cx| {
                                        this.open_edit_rewrite_modal(&rid_edit, window, cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(toggle_switch(
                                    SharedString::from(format!("rw-sw-{}", rule.id)),
                                    rule.enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_rewrite_rule(&rid_sw);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_danger_ghost(
                                    SharedString::from(format!("rw-del-{}", rule.id)),
                                    crate::i18n::t("删除"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.delete_rewrite_rule(&rid_del);
                                        cx.notify();
                                    }),
                                )),
                        )
                })),
        ))
}

/// Tokenized JSON syntax highlighter with click-to-copy per line.
fn render_highlighted_body(raw: &str, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    if raw.is_empty() {
        return div()
            .p_2p5()
            .rounded_md()
            .bg(theme::bg_input())
            .font_family(mono_font())
            .text_xs()
            .text_color(theme::text_tertiary())
            .child(crate::i18n::t("(空响应体)"))
            .into_any_element();
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Ok(pretty) = serde_json::to_string_pretty(&val) {
            return div()
                .p_2p5()
                .rounded_md()
                .bg(theme::bg_input())
                .border_1()
                .border_color(theme::border_hairline())
                .font_family(mono_font())
                .text_xs()
                .flex()
                .flex_col()
                .gap_0p5()
                .children(pretty.lines().enumerate().map(|(idx, line)| {
                    let line_owned = line.to_string();
                    let color = json_line_tokens(line);
                    let mut row = div()
                        .id(SharedString::from(format!("jline-{}", idx)))
                        .px_1()
                        .rounded_sm()
                        .hover(|s| s.bg(theme::bg_row_hover()))
                        .flex()
                        .flex_row()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.copy_text(line_owned.trim().to_string(), crate::i18n::t("JSON 行"), cx);
                            cx.notify();
                        }));
                    for (seg, fg) in color {
                        row = row.child(div().text_color(fg).child(seg));
                    }
                    row
                }))
                .into_any_element();
        }
    }

    div()
        .p_2p5()
        .rounded_md()
        .bg(theme::bg_input())
        .border_1()
        .border_color(theme::border_hairline())
        .font_family(mono_font())
        .text_xs()
        .text_color(theme::sys_teal())
        .child(raw.to_string())
        .into_any_element()
}

fn json_line_tokens(line: &str) -> Vec<(String, gpui::Rgba)> {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let mut tokens = Vec::new();
    if indent_len > 0 {
        tokens.push((" ".repeat(indent_len), theme::text_tertiary()));
    }

    // Detect `"key": value`
    if trimmed.starts_with('"') {
        if let Some(colon_pos) = trimmed.find("\":") {
            let key_part = &trimmed[..colon_pos + 1];
            let rest = &trimmed[colon_pos + 2..];
            tokens.push((key_part.to_string(), theme::sys_blue()));
            tokens.push((": ".to_string(), theme::text_tertiary()));
            let val_trim = rest.trim_start();
            push_json_value_token(&mut tokens, val_trim);
            return tokens;
        }
    }
    push_json_value_token(&mut tokens, trimmed);
    tokens
}

fn push_json_value_token(tokens: &mut Vec<(String, gpui::Rgba)>, val: &str) {
    let (core, comma) = if let Some(stripped) = val.strip_suffix(',') {
        (stripped, true)
    } else {
        (val, false)
    };
    let fg = if core.starts_with('"') {
        theme::sys_green()
    } else if core == "true" || core == "false" || core == "null" {
        theme::sys_indigo()
    } else if core
        .chars()
        .next()
        .map(|c| c.is_ascii_digit() || c == '-')
        .unwrap_or(false)
    {
        theme::sys_amber()
    } else {
        theme::text_tertiary()
    };
    tokens.push((core.to_string(), fg));
    if comma {
        tokens.push((",".to_string(), theme::text_tertiary()));
    }
}

fn render_params_cookies_pane(
    item: &netprism_mitm::CapturedExchange,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let query_pairs: Vec<(String, String)> = item
        .path
        .split_once('?')
        .map(|(_, qs)| {
            let clean = qs.split('#').next().unwrap_or(qs);
            url::form_urlencoded::parse(clean.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        })
        .unwrap_or_default();

    let mut req_cookies = Vec::new();
    for (k, v) in &item.req_headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                let p = part.trim();
                if let Some((ck, cv)) = p.split_once('=') {
                    req_cookies.push((ck.trim().to_string(), cv.trim().to_string()));
                }
            }
        }
    }

    let set_cookies: Vec<(String, String)> = item
        .resp_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| {
            let first = v.split(';').next().unwrap_or(v).trim();
            if let Some((ck, _)) = first.split_once('=') {
                (ck.trim().to_string(), v.clone())
            } else {
                ("Set-Cookie".into(), v.clone())
            }
        })
        .collect();

    div()
        .p_3p5()
        .flex()
        .flex_col()
        .gap_3()
        .child(inset_group(
            crate::i18n::t1("URL Query 参数 ({0})", &(query_pairs.len())),
            Some(crate::i18n::t("点击任意行复制值").into()),
            if query_pairs.is_empty() {
                div()
                    .p_3()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("无 URL 查询参数"))
                    .into_any_element()
            } else {
                render_headers_list("qry", &query_pairs, cx).into_any_element()
            },
        ))
        .child(inset_group(
            crate::i18n::t1("请求 Cookies ({0})", &(req_cookies.len())),
            None,
            if req_cookies.is_empty() {
                div()
                    .p_3()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("无请求 Cookie"))
                    .into_any_element()
            } else {
                render_headers_list("rck", &req_cookies, cx).into_any_element()
            },
        ))
        .child(inset_group(
            crate::i18n::t1("响应 Set-Cookie ({0})", &(set_cookies.len())),
            None,
            if set_cookies.is_empty() {
                div()
                    .p_3()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("无 Set-Cookie 响应头"))
                    .into_any_element()
            } else {
                render_headers_list("sck", &set_cookies, cx).into_any_element()
            },
        ))
}

fn render_headers_list(
    prefix: &'static str,
    headers: &[(String, String)],
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    if headers.is_empty() {
        return div()
            .p_4()
            .text_xs()
            .text_color(theme::text_tertiary())
            .child(crate::i18n::t("(无 Header)"))
            .into_any_element();
    }
    div()
        .p_3()
        .flex()
        .flex_col()
        .gap_1()
        .children(headers.iter().enumerate().map(|(i, (k, v))| {
            let line = format!("{}: {}", k, v);
            div()
                .id(SharedString::from(format!("hdr-{}-{}", prefix, i)))
                .px_1p5()
                .py_0p5()
                .rounded_sm()
                .hover(|s| s.bg(theme::bg_row_hover()))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.copy_text(line.clone(), "Header", cx);
                    cx.notify();
                }))
                .child(kv_line(k, v.clone()))
        }))
        .into_any_element()
}

fn kv_line(k: &str, v: String) -> impl IntoElement {
    div()
        .flex()
        .flex_row()
        .gap_2()
        .text_xs()
        .min_w_0()
        .overflow_hidden()
        .child(
            div()
                .w(px(120.0))
                .flex_shrink_0()
                .whitespace_nowrap()
                .truncate()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::text_secondary())
                .child(k.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .truncate()
                .font_family(mono_font())
                .text_color(theme::text_primary())
                .child(v),
        )
}

fn sort_arrow(
    col: CaptureSortColumn,
    active: CaptureSortColumn,
    asc: bool,
) -> &'static str {
    if col != active {
        ""
    } else if asc {
        " ↑"
    } else {
        " ↓"
    }
}

fn sort_hdr(
    label: &'static str,
    width: gpui::Pixels,
    col: CaptureSortColumn,
    active: CaptureSortColumn,
    asc: bool,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    div()
        .id(SharedString::from(format!("sort-{}", label)))
        .w(width)
        .flex_shrink_0()
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.toggle_capture_sort(col);
            cx.notify();
        }))
        .whitespace_nowrap()
        .child(format!("{}{}", label, sort_arrow(col, active, asc)))
}

fn proto_chip(
    id: &'static str,
    label: String,
    target: CaptureProtocolFilter,
    current: CaptureProtocolFilter,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let active = target == current;
    div()
        .id(id)
        .px_2()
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
        .flex_shrink_0()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.capture_proto_filter = target;
            cx.notify();
        }))
        .child(label)
}

fn seg_btn(
    id: &'static str,
    label: impl Into<SharedString>,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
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
        .child(label.into())
}
