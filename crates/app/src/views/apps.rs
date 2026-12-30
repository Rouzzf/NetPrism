use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font,
    outbound_selector_pill, pill_badge, toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveModal, NetPrismApp, PickerTarget};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, img, px,
};

pub fn render_apps(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let query = app
        .app_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    let rules: Vec<_> = app
        .config
        .app_rules
        .iter()
        .filter(|r| {
            query.is_empty()
                || r.display_name.to_ascii_lowercase().contains(&query)
                || r.matcher.value().to_ascii_lowercase().contains(&query)
                || r.extra_matchers
                    .iter()
                    .any(|m| m.value().to_ascii_lowercase().contains(&query))
        })
        .cloned()
        .collect();

    let running: Vec<_> = app
        .running_apps
        .iter()
        .filter(|p| {
            query.is_empty()
                || p.display_name.to_ascii_lowercase().contains(&query)
                || p.app_bundle_or_dir.to_ascii_lowercase().contains(&query)
        })
        .take(30)
        .cloned()
        .collect();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Clean toolbar: search + native folder picker + refresh
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().child(app.app_search_input.clone()))
                .child(button_primary(
                    "btn-pick-game-dir",
                    "+ 选择游戏目录",
                    cx.listener(|this, _, _, cx| {
                        this.add_app_rule_from_directory_picker();
                        cx.notify();
                    }),
                ))
                .child(button_subtle(
                    "btn-refresh-apps",
                    "刷新进程",
                    cx.listener(|this, _, _, cx| {
                        this.refresh_running_apps();
                        cx.notify();
                    }),
                )),
        )
        // Configured App / Game Rules
        .child(inset_group(
            format!("已绑定应用 / 游戏分流 ({})", rules.len()),
            Some("支持多进程游戏合并（启动器 / 主程序 / 辅助进程共用同一节点）· 点击「+ 子进程」附加".into()),
            if rules.is_empty() {
                div()
                    .p_4()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child("暂无匹配规则，可点击上方「+ 选择游戏目录」或从下方运行中应用列表一键添加。")
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .children(rules.into_iter().enumerate().map(|(i, rule)| {
                        let id_en = rule.id.clone();
                        let id_pick = rule.id.clone();
                        let id_mitm = rule.id.clone();
                        let id_del = rule.id.clone();
                        let id_attach = rule.id.clone();
                        let mitm_on = rule.mitm_enabled;
                        let icon_path = app.app_icon_cache.get(rule.matcher.value()).cloned();

                        div()
                            .id(SharedString::from(format!("app-card-{}", rule.id)))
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
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .flex_1()
                                    .child(match icon_path {
                                        Some(p) => img(p)
                                            .w(px(24.0))
                                            .h(px(24.0))
                                            .rounded_md()
                                            .flex_shrink_0()
                                            .into_any_element(),
                                        None => div()
                                            .w(px(24.0))
                                            .h(px(24.0))
                                            .rounded_md()
                                            .bg(theme::bg_pill())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .flex_shrink_0()
                                            .child(icon(
                                                IconKind::Apps,
                                                14.0,
                                                if rule.enabled {
                                                    theme::sys_blue()
                                                } else {
                                                    theme::text_tertiary()
                                                },
                                            ))
                                            .into_any_element(),
                                    })
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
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
                                                            .child(rule.display_name),
                                                    )
                                                    .child(pill_badge(
                                                        rule.matcher.badge(),
                                                        theme::sys_indigo(),
                                                        theme::tint_indigo(),
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .flex_wrap()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .font_family(mono_font())
                                                            .text_xs()
                                                            .text_color(theme::text_tertiary())
                                                            .child(rule.matcher.value().to_string()),
                                                    )
                                                    .children(rule.extra_matchers.into_iter().map(
                                                        |m| {
                                                            pill_badge(
                                                                format!("+ {}", m.value()),
                                                                theme::sys_teal(),
                                                                theme::tint_teal(),
                                                            )
                                                        },
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .child(button_subtle(
                                        SharedString::from(format!("app-add-sub-{}", rule.id)),
                                        "+ 子进程",
                                        cx.listener(move |this, _, window, cx| {
                                            this.open_modal(
                                                ActiveModal::AttachExtraMatcher(id_attach.clone()),
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(outbound_selector_pill(
                                        SharedString::from(format!("app-pick-{}", rule.id)),
                                        rule.target_outbound.clone(),
                                        theme::sys_blue(),
                                        cx.listener(move |this, _, window, cx| {
                                            this.open_picker(
                                                PickerTarget::AppRule(id_pick.clone()),
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("app-mitm-{}", rule.id)))
                                            .px_2p5()
                                            .py_1()
                                            .rounded_md()
                                            .bg(if mitm_on {
                                                theme::tint_amber()
                                            } else {
                                                theme::bg_pill()
                                            })
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if mitm_on {
                                                theme::sys_amber()
                                            } else {
                                                theme::text_tertiary()
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.toggle_rule_mitm(&id_mitm);
                                                cx.notify();
                                            }))
                                            .child(if mitm_on { "抓包 ON" } else { "抓包 OFF" }),
                                    )
                                    .child(toggle_switch(
                                        SharedString::from(format!("app-sw-{}", rule.id)),
                                        rule.enabled,
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_app_rule_enabled(&id_en);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_danger_ghost(
                                        SharedString::from(format!("app-del-{}", rule.id)),
                                        "移除",
                                        cx.listener(move |this, _, _, cx| {
                                            this.delete_app_rule(&id_del);
                                            cx.notify();
                                        }),
                                    )),
                            )
                    }))
                    .into_any_element()
            },
        ))
        // Live running apps list with real extracted macOS icons
        .child(inset_group(
            format!("本机运行中的应用 ({})", running.len()),
            Some("macOS 自动按 .app 包聚合并提取原生图标 · Windows 按安装目录聚合".into()),
            div()
                .flex()
                .flex_col()
                .children(running.into_iter().enumerate().map(|(i, item)| {
                    let app_clone = item.clone();
                    let icon_path = app.app_icon_cache.get(&item.app_bundle_or_dir).cloned();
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
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2p5()
                                .flex_1()
                                .child(match icon_path {
                                    Some(p) => img(p)
                                        .w(px(22.0))
                                        .h(px(22.0))
                                        .rounded_md()
                                        .flex_shrink_0()
                                        .into_any_element(),
                                    None => div()
                                        .w(px(22.0))
                                        .h(px(22.0))
                                        .rounded_md()
                                        .bg(theme::bg_pill())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(icon(IconKind::Folder, 12.0, theme::text_tertiary()))
                                        .into_any_element(),
                                })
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
                                                        .child(item.display_name),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(mono_font())
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(format!("{} MB", item.memory_mb)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family(mono_font())
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(item.app_bundle_or_dir),
                                        ),
                                ),
                        )
                        .child(button_subtle(
                            SharedString::from(format!("bind-app-{}-{}", item.pid, i)),
                            "+ 添加分流",
                            cx.listener(move |this, _, _, cx| {
                                this.bind_running_app_by_path(&app_clone);
                                cx.notify();
                            }),
                        ))
                })),
        ))
}
