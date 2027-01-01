use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
    toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveModal, NetPrismApp};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString, Styled, div,
};

pub fn render_modules(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let modules = app.config.modules.clone();
    let enabled_count = modules.iter().filter(|m| m.enabled).count();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Profile JS Override Studio (Clash Verge-compatible JS transform pipeline)
        .child(inset_group(
            crate::i18n::t("配置覆写脚本 (Profile JS Override)"),
            Some(crate::i18n::t("每次编译 sing-box JSON 时自动执行 transform(config) / main(config)（内嵌 boa_engine ES2023）").into()),
            div()
                .p_3p5()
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
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_1p5()
                                .child(button_subtle(
                                    "ovr-tpl-quic",
                                    crate::i18n::t("模板: 屏蔽 QUIC"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_override_template("quic", cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "ovr-tpl-dns",
                                    crate::i18n::t("模板: 内网 DNS 直连"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_override_template("dns", cx);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_subtle(
                                    "ovr-tpl-dbg",
                                    crate::i18n::t("模板: Debug 日志"),
                                    cx.listener(|this, _, _, cx| {
                                        this.apply_override_template("debug", cx);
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
                                .child(if let Some(ref err) = app.override_last_error {
                                    pill_badge(
                                        crate::i18n::t1("错误: {0}", &(err.chars().take(28).collect::<String>())),
                                        theme::sys_red(),
                                        theme::tint_red(),
                                    )
                                    .into_any_element()
                                } else if app.config.override_enabled
                                    && !app.config.override_script.trim().is_empty()
                                {
                                    pill_badge(crate::i18n::t("✓ 覆写已生效"),
                                        theme::sys_green(),
                                        theme::tint_green(),
                                    )
                                    .into_any_element()
                                } else {
                                    pill_badge(crate::i18n::t("未启用"),
                                        theme::text_tertiary(),
                                        theme::bg_pill(),
                                    )
                                    .into_any_element()
                                })
                                .child(toggle_switch(
                                    "sw-override-enabled",
                                    app.config.override_enabled,
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_override_script();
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
                        .child(div().flex_1().child(app.override_script_input.clone()))
                        .child(button_primary(
                            "btn-save-override",
                            crate::i18n::t("应用并编译"),
                            cx.listener(|this, _, _, cx| {
                                this.save_override_script(cx);
                                cx.notify();
                            }),
                        )),
                )
                .children(app.override_last_error.as_ref().map(|err| {
                    div()
                        .px_2p5()
                        .py_1p5()
                        .rounded_md()
                        .bg(theme::tint_red())
                        .font_family(mono_font())
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(err.clone())
                })),
        ))
        // Clean header bar with "+ 创建模块" modal button
        .child(
            div()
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
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(crate::i18n::t("可插拔规则模块 (Surge Modules)")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("启用后自动注入路由规则与改写规则，并参与 sing-box 编译")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(button_subtle(
                            "btn-import-local-sgm",
                            crate::i18n::t("导入本地 .sgmodule"),
                            cx.listener(|this, _, _, cx| {
                                this.import_local_sgmodule_file();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-open-import-sgm-modal",
                            crate::i18n::t("导入 .sgmodule"),
                            cx.listener(|this, _, window, cx| {
                                this.open_modal(ActiveModal::ImportSgModule, window, cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_primary(
                            "btn-open-add-mod-modal",
                            crate::i18n::t("+ 创建模块"),
                            cx.listener(|this, _, window, cx| {
                                this.open_modal(ActiveModal::AddModule, window, cx);
                                cx.notify();
                            }),
                        )),
                ),
        )
        .child(inset_group(
            crate::i18n::t2("已安装模块 ({0} / {1} 启用)", &(enabled_count), &(modules.len())),
            Some(crate::i18n::t("内置广告拦截、游戏 CDN 直连、AI 专线与调试头").into()),
            div()
                .flex()
                .flex_col()
                .children(modules.into_iter().enumerate().map(|(i, m)| {
                    let id_sw = m.id.clone();
                    let id_del = m.id.clone();
                    let rule_cnt = m.rules.len();
                    let rw_cnt = m.rewrite_rules.len();
                    let is_builtin = m.id.starts_with("mod-");

                    div()
                        .px_3p5()
                        .py_3()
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
                                .child(icon(
                                    IconKind::Modules,
                                    18.0,
                                    if m.enabled {
                                        theme::sys_indigo()
                                    } else {
                                        theme::text_tertiary()
                                    },
                                ))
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
                                                        .text_color(if m.enabled {
                                                            theme::text_primary()
                                                        } else {
                                                            theme::text_secondary()
                                                        })
                                                        .child(m.name),
                                                )
                                                .child(if rule_cnt > 0 {
                                                    pill_badge(
                                                        crate::i18n::t1("{0} 条规则", &(rule_cnt)),
                                                        theme::sys_blue(),
                                                        theme::tint_blue(),
                                                    )
                                                    .into_any_element()
                                                } else {
                                                    div().into_any_element()
                                                })
                                                .child(if rw_cnt > 0 {
                                                    pill_badge(
                                                        crate::i18n::t1("{0} 条改写", &(rw_cnt)),
                                                        theme::sys_amber(),
                                                        theme::tint_amber(),
                                                    )
                                                    .into_any_element()
                                                } else {
                                                    div().into_any_element()
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(m.description),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .flex_wrap()
                                                .gap_1()
                                                .children(m.rules.into_iter().take(4).map(|r| {
                                                    div()
                                                        .px_1p5()
                                                        .py(gpui::px(1.0))
                                                        .rounded_sm()
                                                        .bg(theme::bg_input())
                                                        .font_family(mono_font())
                                                        .text_xs()
                                                        .text_color(theme::text_tertiary())
                                                        .child(format!(
                                                            "{} → {}",
                                                            r.pattern, r.target_outbound
                                                        ))
                                                })),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(toggle_switch(
                                    SharedString::from(format!("mod-sw-{}", m.id)),
                                    m.enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_module(&id_sw);
                                        cx.notify();
                                    }),
                                ))
                                .child(if !is_builtin {
                                    button_danger_ghost(
                                        SharedString::from(format!("mod-del-{}", m.id)),
                                        crate::i18n::t("删除"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.delete_module(&id_del);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                } else {
                                    div().into_any_element()
                                }),
                        )
                })),
        ))
        // Surge Cron Scripts (shared `$persistentStore` + `$notification`)
        .child(
            div()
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
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(crate::i18n::t("定时脚本 (Surge Cron Scripts)")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(crate::i18n::t("内嵌 boa_engine ES2023 运行时 · 与 MITM 共享 $persistentStore 持久化存储")),
                        ),
                )
                .child(button_primary(
                    "btn-open-add-cron-modal",
                    crate::i18n::t("+ 新建定时脚本"),
                    cx.listener(|this, _, window, cx| {
                        this.open_modal(ActiveModal::AddCronScript, window, cx);
                        cx.notify();
                    }),
                )),
        )
        .child(inset_group(
            crate::i18n::t1("定时脚本列表 ({0})", &(app.config.cron_scripts.len())),
            None,
            div().flex().flex_col().children(
                app.config
                    .cron_scripts
                    .clone()
                    .into_iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let cid_run = c.id.clone();
                        let cid_sw = c.id.clone();
                        let cid_del = c.id.clone();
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
                                                    .child(c.name),
                                            )
                                            .child(pill_badge(
                                                format!("{}s", c.interval_secs),
                                                theme::sys_teal(),
                                                theme::tint_teal(),
                                            ))
                                            .child(if !c.last_run.is_empty() {
                                                pill_badge(
                                                    crate::i18n::t1("上次 {0}", &(c.last_run)),
                                                    theme::sys_green(),
                                                    theme::tint_green(),
                                                )
                                                .into_any_element()
                                            } else {
                                                div().into_any_element()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(if c.last_output.is_empty() {
                                                c.script
                                            } else {
                                                c.last_output
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .child(button_subtle(
                                        SharedString::from(format!("cron-run-{}", c.id)),
                                        crate::i18n::t("立即运行"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.run_cron_script_now(&cid_run);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(toggle_switch(
                                        SharedString::from(format!("cron-sw-{}", c.id)),
                                        c.enabled,
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_cron_script(&cid_sw);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_danger_ghost(
                                        SharedString::from(format!("cron-del-{}", c.id)),
                                        crate::i18n::t("删"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.delete_cron_script(&cid_del);
                                            cx.notify();
                                        }),
                                    )),
                            )
                    }),
            ),
        ))
}
