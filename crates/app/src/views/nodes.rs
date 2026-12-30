use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
};
use crate::icons::{IconKind, icon};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use netprism_core::ProxyProtocol;

pub fn render_nodes(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let groups = app.config.policy_groups.clone();
    let nodes = app.config.nodes.clone();
    let user_node_count = nodes
        .iter()
        .filter(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block))
        .count();
    let default_tag = app.config.default_outbound.clone();
    let subs = app.config.subscriptions.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Subscription import & latency toolbar
        .child(inset_group(
            "订阅导入与测速",
            Some(
                if app.fetching_sub {
                    "正在拉取远程订阅（支持 302 重定向 / gzip / br / HTTP2 / 代理回退）..."
                } else {
                    "支持 Surge [Proxy] / Clash YAML / sing-box JSON / 订阅 URL / Deep Link / VMess·SS·VLESS·HY2"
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
                            if app.fetching_sub { "拉取中..." } else { "导入" },
                            cx.listener(|this, _, _, cx| {
                                this.import_subscription_input(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-latency-all",
                            if app.testing_latency { "测速中..." } else { "全部测速" },
                            cx.listener(|this, _, _, cx| {
                                this.run_latency_test();
                                cx.notify();
                            }),
                        )),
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
                .child("当前为纯净配置，尚未添加代理节点。请在上方粘贴订阅链接（https://）或 Surge [Proxy] / Clash YAML / 节点 URI 后点击「导入」。")
                .into_any_element()
        } else {
            div().into_any_element()
        })
        // Policy groups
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
                        .child("策略组 (Policy Groups)"),
                )
                .children(groups.into_iter().map(|group| {
                    let gid = group.id.clone();
                    let is_default_grp = group.tag == default_tag;
                    let selected = group.selected.clone();
                    let tag_set = group.tag.clone();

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
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(icon(IconKind::Policy, 15.0, theme::sys_blue()))
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(group.tag),
                                        )
                                        .child(pill_badge(
                                            group.kind.label(),
                                            theme::sys_teal(),
                                            theme::tint_teal(),
                                        ))
                                        .child(pill_badge(
                                            format!("当前: {}", selected),
                                            theme::sys_green(),
                                            theme::tint_green(),
                                        )),
                                )
                                .child(button_subtle(
                                    SharedString::from(format!("grp-def-{}", group.id)),
                                    if is_default_grp { "默认出站" } else { "设为默认" },
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_default_outbound(&tag_set);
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
                                .children(group.members.into_iter().map(|member| {
                                    let is_sel = member == selected;
                                    let g_id = gid.clone();
                                    let m_name = member.clone();
                                    let m_lat = nodes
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
                                })),
                        )
                })),
        )
        // Surge-style 3-column compact node card grid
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
                                .child(format!("全部节点 ({})", nodes.len())),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child("点击卡片设为默认出站 · 延迟为并发 TCP 握手耗时"),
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
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(theme::text_primary())
                                                        .child(node.tag),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(mono_font())
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(lat_color)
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
                                                            theme::sys_blue(),
                                                            theme::tint_blue(),
                                                        ))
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
                                                    button_danger_ghost(
                                                        SharedString::from(format!(
                                                            "del-node-{}",
                                                            node.id
                                                        )),
                                                        "删",
                                                        cx.listener(move |this, _, _, cx| {
                                                            cx.stop_propagation();
                                                            this.delete_node(&del_id);
                                                            cx.notify();
                                                        }),
                                                    )
                                                    .into_any_element()
                                                } else {
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child("内置")
                                                        .into_any_element()
                                                }),
                                        )
                                }))
                                .children(
                                    (row_chunk.len()..3)
                                        .map(|_| div().flex_1().h(px(1.0))),
                                )
                        })),
                ),
        )
        // Subscription history
        .child(if subs.is_empty() {
            div().into_any_element()
        } else {
            inset_group(
                "已导入订阅源",
                None,
                div()
                    .flex()
                    .flex_col()
                    .children(subs.into_iter().enumerate().map(|(i, s)| {
                        let sub_id_ref = s.id.clone();
                        let sub_id_del = s.id.clone();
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
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::text_primary())
                                            .child(s.name),
                                    )
                                    .child(
                                        div()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(s.url),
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
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_secondary())
                                            .child(format!("+{} 节点 · {}", s.node_count, s.last_updated)),
                                    )
                                    .child(button_subtle(
                                        SharedString::from(format!("sub-ref-{}", s.id)),
                                        "更新",
                                        cx.listener(move |this, _, _, cx| {
                                            this.refresh_subscription(&sub_id_ref);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_danger_ghost(
                                        SharedString::from(format!("sub-del-{}", s.id)),
                                        "删",
                                        cx.listener(move |this, _, _, cx| {
                                            this.delete_subscription(&sub_id_del);
                                            cx.notify();
                                        }),
                                    )),
                            )
                    })),
            )
            .into_any_element()
        })
}
