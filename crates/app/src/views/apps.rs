use crate::clash_api::format_bytes;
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
                    crate::i18n::t("+ 选择游戏目录"),
                    cx.listener(|this, _, _, cx| {
                        this.add_app_rule_from_directory_picker();
                        cx.notify();
                    }),
                ))
                .child(button_subtle(
                    "btn-refresh-apps",
                    crate::i18n::t("刷新进程"),
                    cx.listener(|this, _, _, cx| {
                        this.refresh_running_apps();
                        cx.notify();
                    }),
                )),
        )
        // Compact 1-click Game & Dev App Suite Presets Pill Strip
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
                .gap_1p5()
                .child(
                    div()
                        .pr_1()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("常用套件:")),
                )
                .children(
                    [
                        ("ap-steam", crate::i18n::t("+ Steam 套件"), "Steam", "steam_osx", &["steamwebhelper", "Steam Helper"][..], "Proxy"),
                        ("ap-disc", "+ Discord", "Discord", "Discord", &["Discord Helper", "Discord Helper (Renderer)"][..], "Proxy"),
                        ("ap-cursor", "+ Cursor / VSCode", "Cursor", "Cursor", &["Cursor Helper", "Code Helper"][..], "Proxy"),
                        ("ap-docker", "+ Docker / OrbStack", "Docker & OrbStack", "OrbStack", &["OrbStack Helper", "com.docker.backend"][..], "DIRECT"),
                        ("ap-term", "+ Termius SSH", "Termius SSH", "Termius", &["Termius Helper", "ssh"][..], "DIRECT"),
                        ("ap-brw", "+ Chrome / Arc", crate::i18n::t("浏览器"), "Google Chrome", &["Google Chrome Helper", "Arc"][..], "Proxy"),
                    ]
                    .into_iter()
                    .map(|(id, lbl, name, main_p, extras, out)| {
                        button_subtle(
                            id,
                            lbl,
                            cx.listener(move |this, _, _, cx| {
                                this.bind_preset_app_suite(name, main_p, extras, out);
                                cx.notify();
                            }),
                        )
                    }),
                ),
        )
        // Configured App / Game Rules
        .child(inset_group(
            crate::i18n::t1("已绑定应用 / 游戏分流 ({0})", &(rules.len())),
            Some(crate::i18n::t("支持多进程游戏合并（启动器 / 主程序 / 辅助进程共用同一节点）· 点击「+ 子进程」附加").into()),
            if rules.is_empty() {
                div()
                    .p_4()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无匹配规则，可点击上方「+ 选择游戏目录」或从下方运行中应用列表一键添加。"))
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
                        let match_val_lc = rule.matcher.value().to_ascii_lowercase();
                        let name_lc = rule.display_name.to_ascii_lowercase();
                        let live_conn_cnt = app
                            .active_connections
                            .iter()
                            .filter(|c| {
                                let p = c.process.to_ascii_lowercase();
                                (!p.is_empty() && (match_val_lc.contains(&p) || p.contains(&name_lc)))
                                    || rule
                                        .extra_matchers
                                        .iter()
                                        .any(|m| p.contains(&m.value().to_ascii_lowercase()))
                            })
                            .count();
                        let app_session_bytes: u64 = app
                            .traffic_by_process
                            .iter()
                            .filter(|(k, _)| {
                                let p = k.to_ascii_lowercase();
                                match_val_lc.contains(&p)
                                    || p.contains(&name_lc)
                                    || rule
                                        .extra_matchers
                                        .iter()
                                        .any(|m| p.contains(&m.value().to_ascii_lowercase()))
                            })
                            .map(|(_, &(u, d, _))| u + d)
                            .sum();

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
                                    .min_w_0()
                                    .overflow_hidden()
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
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_sm()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(theme::text_primary())
                                                            .child(rule.display_name),
                                                    )
                                                    .child(pill_badge(
                                                        rule.matcher.badge(),
                                                        theme::sys_indigo(),
                                                        theme::tint_indigo(),
                                                    ))
                                                    .children((live_conn_cnt > 0 || app_session_bytes > 0).then(|| {
                                                        pill_badge(
                                                            crate::i18n::t2("{0} 连接 · {1}", &(live_conn_cnt), &(format_bytes(app_session_bytes))),
                                                            theme::sys_green(),
                                                            theme::tint_green(),
                                                        )
                                                    })),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .flex_wrap()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .font_family(mono_font())
                                                            .text_xs()
                                                            .text_color(theme::text_tertiary())
                                                            .child(rule.matcher.value().to_string()),
                                                    )
                                                    .children(rule.extra_matchers.into_iter().enumerate().map(
                                                        |(ex_idx, m)| {
                                                            let rid_rm = rule.id.clone();
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "app-ex-rm-{}-{}",
                                                                    rule.id, ex_idx
                                                                )))
                                                                .px_2()
                                                                .py(gpui::px(2.0))
                                                                .rounded_full()
                                                                .bg(theme::tint_teal())
                                                                .text_xs()
                                                                .text_color(theme::sys_teal())
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                                    this.remove_extra_matcher(&rid_rm, ex_idx);
                                                                    cx.notify();
                                                                }))
                                                                .child(format!("+ {} ×", m.value()))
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
                                    .flex_shrink_0()
                                    .child(button_subtle(
                                        SharedString::from(format!("app-add-sub-{}", rule.id)),
                                        crate::i18n::t("+ 子进程"),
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
                                            .child(if mitm_on { crate::i18n::t("抓包 ON") } else { crate::i18n::t("抓包 OFF") }),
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
                                        crate::i18n::t("移除"),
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
        // Live running apps in a clean 2-column compact card grid (Nano Banana Screen 4)
        .child(inset_group(
            crate::i18n::t1("本机运行中的应用 ({0})", &(running.len())),
            Some(crate::i18n::t("macOS 自动按 .app 包聚合并提取原生图标 · Windows 按安装目录聚合").into()),
            if running.is_empty() {
                div()
                    .p_6()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(crate::i18n::t("未找到匹配的运行中应用"))
                    .into_any_element()
            } else {
                let mut grid_rows = Vec::new();
                for (row_idx, pair) in running.chunks(2).enumerate() {
                    let mut row = div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_stretch()
                        .gap_2p5();
                    for (col_idx, item) in pair.iter().enumerate() {
                        let i = row_idx * 2 + col_idx;
                        let app_clone = item.clone();
                        let icon_path = app.app_icon_cache.get(&item.app_bundle_or_dir).cloned();
                        row = row.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .px_3()
                                .py_2p5()
                                .rounded_xl()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2p5()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2p5()
                                        .child(match icon_path {
                                            Some(p) => img(p)
                                                .w(px(28.0))
                                                .h(px(28.0))
                                                .rounded_md()
                                                .flex_shrink_0()
                                                .into_any_element(),
                                            None => div()
                                                .w(px(28.0))
                                                .h(px(28.0))
                                                .rounded_md()
                                                .bg(theme::bg_pill())
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .flex_shrink_0()
                                                .child(icon(IconKind::Folder, 13.0, theme::text_tertiary()))
                                                .into_any_element(),
                                        })
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_sm()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(theme::text_primary())
                                                        .child(item.display_name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .font_family(mono_font())
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(format!("PID {} · {} MB", item.pid, item.memory_mb)),
                                                ),
                                        ),
                                )
                                .child(
                                    div().flex_shrink_0().child(button_subtle(
                                        SharedString::from(format!("bind-app-{}-{}", item.pid, i)),
                                        crate::i18n::t("+ 添加分流"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.bind_running_app_by_path(&app_clone);
                                            cx.notify();
                                        }),
                                    )),
                                ),
                        );
                    }
                    if pair.len() < 2 {
                        row = row.child(div().flex_1().min_w_0());
                    }
                    grid_rows.push(row);
                }
                div()
                    .p_3()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .children(grid_rows)
                    .into_any_element()
            },
        ))
}
