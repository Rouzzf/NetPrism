use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font,
    outbound_selector_pill, pill_badge, toggle_switch,
};
use crate::state::{ActiveModal, NetPrismApp, PickerTarget, RuleSourceFilter};
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div,
};
use netprism_core::{RuleKind, RulePresetProfile};

pub fn render_rules(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let query = app
        .rule_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    let src_filter = app.rule_source_filter;
    let filtered: Vec<_> = app
        .config
        .route_rules
        .iter()
        .enumerate()
        .filter(|(_, r)| match src_filter {
            RuleSourceFilter::All => true,
            RuleSourceFilter::Custom => r.source_id.is_none(),
            RuleSourceFilter::Subscription => r.source_id.is_some(),
        })
        .filter(|(_, r)| {
            query.is_empty()
                || r.pattern.to_ascii_lowercase().contains(&query)
                || r.target_outbound.to_ascii_lowercase().contains(&query)
                || r.kind.badge().to_ascii_lowercase().contains(&query)
        })
        .map(|(idx, r)| (idx + 1, r.clone()))
        .collect();

    let eval = app.rule_eval_result.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Scenario Preset & GitHub Open-Source SRS Rule-Set Sync Bar
        .child(inset_group(
            crate::i18n::t("内置开源分流方案 (GitHub SagerNet SRS)"),
            Some(
                match &app.config.ruleset_last_synced {
                    Some(ts) => format!("GitHub 规则库已同步 · {}", ts),
                    None => "当前使用内置离线兜底 · 点击右侧可同步 GitHub 最新 .srs".into(),
                }
                .into(),
            ),
            div()
                .p_3()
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
                        .children(RulePresetProfile::all().into_iter().map(|preset| {
                            let active = app.config.rule_preset == preset;
                            if active {
                                button_primary(
                                    SharedString::from(format!("rpre-{:?}", preset)),
                                    preset.label(),
                                    cx.listener(move |this, _, _, cx| {
                                        this.apply_rule_preset(preset);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            } else {
                                button_subtle(
                                    SharedString::from(format!("rpre-{:?}", preset)),
                                    preset.label(),
                                    cx.listener(move |this, _, _, cx| {
                                        this.apply_rule_preset(preset);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            }
                        })),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(button_subtle(
                            "btn-sync-github-srs",
                            if app.ruleset_syncing {
                                "同步中..."
                            } else {
                                "更新 GitHub 规则库"
                            },
                            cx.listener(|this, _, _, cx| {
                                this.sync_github_rulesets_now();
                                cx.notify();
                            }),
                        ))
                        .child(button_primary(
                            "btn-open-add-rule-modal-top",
                            crate::i18n::t("+ 新增规则"),
                            cx.listener(|this, _, window, cx| {
                                this.open_modal(ActiveModal::EditRouteRule(None), window, cx);
                                cx.notify();
                            }),
                        )),
                ),
        ))
        // Surge-style Rule Tester
        .child(inset_group(
            crate::i18n::t("规则实时测试器 (Surge Rule Tester)"),
            Some(crate::i18n::t("输入域名、IPv4 或进程名，立即验证命中的模块/规则与完整策略链").into()),
            div()
                .p_3()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().child(app.rule_test_input.clone()))
                        .child(button_primary(
                            "btn-rule-test",
                            crate::i18n::t("测试匹配"),
                            cx.listener(|this, _, _, cx| {
                                this.run_rule_test(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(match eval {
                    Some(res) => div()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_hairline())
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
                                .items_center()
                                .gap_2()
                                .child(pill_badge(
                                    match res.rule_index {
                                        Some(idx) => {
                                            crate::i18n::t2("命中 #{0} · {1}", &(idx), &(res.matched_kind))
                                        }
                                        None => crate::i18n::t1("命中 {0}", &(res.matched_kind)),
                                    },
                                    theme::sys_teal(),
                                    theme::tint_teal(),
                                ))
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_primary())
                                        .child(res.matched_pattern),
                                )
                                .child(if res.mitm_intercepted {
                                    pill_badge(crate::i18n::t("MITM 解密"), theme::sys_amber(), theme::tint_amber())
                                        .into_any_element()
                                } else {
                                    pill_badge(crate::i18n::t("直通无抓包"), theme::sys_green(), theme::tint_green())
                                        .into_any_element()
                                }),
                        )
                        .child(
                            div()
                                .font_family(mono_font())
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme::sys_blue())
                                .child(crate::i18n::t1("出站链路: {0}", &(res.resolved_chain.join(" → ")))),
                        )
                        .into_any_element(),
                    None => div().into_any_element(),
                }),
        ))
        // Built-in practical rule presets (1-click add YouTube / Google / OpenAI / GitHub / etc.)
        .child(inset_group(
            crate::i18n::t("常用规则一键添加（Built-in Presets）"),
            Some(crate::i18n::t("点击即加入上方列表并自动去重，基于 sing-box 官方 GeoSite / Port 规则库").into()),
            div()
                .p_3()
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
                        .gap_1p5()
                        .children(
                            [
                                ("p-tt", "+ TikTok", RuleKind::GeoSite, "tiktok", "Proxy", "TikTok 浏览器与视频分流"),
                                ("p-yt", "+ YouTube", RuleKind::GeoSite, "youtube", "Proxy", crate::i18n::t("YouTube 视频与流媒体")),
                                ("p-gg", "+ Google", RuleKind::GeoSite, "google", "Proxy", crate::i18n::t("Google 搜索 / Gmail / Drive")),
                                ("p-oai", "+ OpenAI", RuleKind::GeoSite, "openai", "Proxy", "OpenAI / ChatGPT"),
                                ("p-ant", "+ Claude", RuleKind::GeoSite, "anthropic", "Proxy", "Claude / Anthropic"),
                                ("p-gh", "+ GitHub", RuleKind::GeoSite, "github", "Proxy", crate::i18n::t("GitHub 代码与 Release")),
                                ("p-tg", "+ Telegram", RuleKind::GeoSite, "telegram", "Proxy", crate::i18n::t("Telegram 即时通讯")),
                                ("p-nf", "+ Netflix", RuleKind::GeoSite, "netflix", "Proxy", crate::i18n::t("Netflix 流媒体")),
                                ("p-x", "+ X/Twitter", RuleKind::GeoSite, "twitter", "Proxy", "X / Twitter"),
                                ("p-apple", crate::i18n::t("+ Apple 直连"), RuleKind::GeoSite, "apple", "DIRECT", crate::i18n::t("Apple 服务直连")),
                                ("p-ads", crate::i18n::t("+ 广告拦截"), RuleKind::GeoSite, "category-ads-all", "BLOCK", crate::i18n::t("广告与跟踪拦截")),
                                ("p-ssh", "+ SSH :22", RuleKind::Port, "22", "DIRECT", crate::i18n::t("SSH 默认直连")),
                            ]
                            .into_iter()
                            .map(|(id, label, kind, pat, out, note)| {
                                button_subtle(
                                    id,
                                    label,
                                    cx.listener(move |this, _, _, cx| {
                                        this.add_preset_rule(kind, pat, out, note);
                                        cx.notify();
                                    }),
                                )
                            }),
                        ),
                )
                .child(button_primary(
                    "btn-import-all-builtins",
                    crate::i18n::t("一键补齐全部内置规则"),
                    cx.listener(|this, _, _, cx| {
                        this.import_all_builtin_rules();
                        cx.notify();
                    }),
                )),
        ))
        // Clean toolbar: Search + source filter + deduplicate + "+ 新增规则" modal trigger
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().child(app.rule_search_input.clone()))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .children(
                            [
                                ("rsf-all", crate::i18n::t("全部"), RuleSourceFilter::All),
                                ("rsf-cust", crate::i18n::t("自定义"), RuleSourceFilter::Custom),
                                ("rsf-sub", crate::i18n::t("订阅"), RuleSourceFilter::Subscription),
                            ]
                            .into_iter()
                            .map(|(id, lbl, f)| {
                                let active = src_filter == f;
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
                                        this.rule_source_filter = f;
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            }),
                        ),
                )
                .child(button_subtle(
                    "btn-dedup-rules",
                    crate::i18n::t("清理重复"),
                    cx.listener(|this, _, _, cx| {
                        this.deduplicate_route_rules();
                        cx.notify();
                    }),
                ))
                .child(button_primary(
                    "btn-open-add-rule-modal",
                    crate::i18n::t("+ 新增规则"),
                    cx.listener(|this, _, window, cx| {
                        this.open_modal(ActiveModal::EditRouteRule(None), window, cx);
                        cx.notify();
                    }),
                )),
        )
        // Ordered rules list
        .child(inset_group(
            crate::i18n::t1("分流规则列表 ({0})", &(filtered.len())),
            Some(crate::i18n::t("优先级：应用 > 模块 > 规则 > FINAL · 点击出口切换策略 · ↑/↓ 调整顺序").into()),
            if filtered.is_empty() {
                div()
                    .p_4()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无匹配规则。"))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .children(filtered.into_iter().enumerate().map(|(row_i, (prio, rr))| {
                        let (fg, bg) = rule_kind_colors(rr.kind);
                        let id_up = rr.id.clone();
                        let id_dn = rr.id.clone();
                        let id_pin = rr.id.clone();
                        let id_edit = rr.id.clone();
                        let id_pick = rr.id.clone();
                        let id_sw = rr.id.clone();
                        let id_del = rr.id.clone();
                        let pat_lc = rr.pattern.to_ascii_lowercase();
                        let hits: u64 = app
                            .rule_hit_counts
                            .iter()
                            .filter(|(k, _)| k.contains(&pat_lc))
                            .map(|(_, &v)| v)
                            .sum();

                        div()
                            .px_3p5()
                            .py_2()
                            .border_t_1()
                            .border_color(if row_i == 0 {
                                theme::bg_group()
                            } else {
                                theme::border_hairline()
                            })
                            .hover(|s| s.bg(theme::bg_row_hover()))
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
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .w(gpui::px(28.0))
                                            .flex_shrink_0()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(format!("#{}", prio)),
                                    )
                                    .child(pill_badge(rr.kind.badge(), fg, bg))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if rr.enabled {
                                                theme::text_primary()
                                            } else {
                                                theme::text_tertiary()
                                            })
                                            .child(rr.pattern),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(rr.note),
                                    )
                                    .children((hits > 0).then(|| {
                                        pill_badge(
                                            crate::i18n::t1("{0} 命中", &(hits)),
                                            theme::sys_green(),
                                            theme::tint_green(),
                                        )
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .flex_shrink_0()
                                    .child(outbound_selector_pill(
                                        SharedString::from(format!("rr-pick-{}", rr.id)),
                                        rr.target_outbound.clone(),
                                        target_color(&rr.target_outbound),
                                        cx.listener(move |this, _, window, cx| {
                                            this.open_picker(
                                                PickerTarget::RouteRule(id_pick.clone()),
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("rr-pin-{}", rr.id)))
                                            .px_1p5()
                                            .py_1()
                                            .rounded_sm()
                                            .hover(|s| s.bg(theme::bg_pill()))
                                            .text_xs()
                                            .text_color(theme::text_secondary())
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.pin_route_rule_top(&id_pin);
                                                cx.notify();
                                            }))
                                            .child(crate::i18n::t("顶")),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("rr-up-{}", rr.id)))
                                            .px_1p5()
                                            .py_1()
                                            .rounded_sm()
                                            .hover(|s| s.bg(theme::bg_pill()))
                                            .text_xs()
                                            .text_color(theme::text_secondary())
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.move_route_rule(&id_up, -1);
                                                cx.notify();
                                            }))
                                            .child("↑"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("rr-dn-{}", rr.id)))
                                            .px_1p5()
                                            .py_1()
                                            .rounded_sm()
                                            .hover(|s| s.bg(theme::bg_pill()))
                                            .text_xs()
                                            .text_color(theme::text_secondary())
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.move_route_rule(&id_dn, 1);
                                                cx.notify();
                                            }))
                                            .child("↓"),
                                    )
                                    .child(button_subtle(
                                        SharedString::from(format!("rr-edit-{}", rr.id)),
                                        crate::i18n::t("编辑"),
                                        cx.listener(move |this, _, window, cx| {
                                            this.open_modal(
                                                ActiveModal::EditRouteRule(Some(id_edit.clone())),
                                                window,
                                                cx,
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(toggle_switch(
                                        SharedString::from(format!("rr-sw-{}", rr.id)),
                                        rr.enabled,
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_route_rule(&id_sw);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_danger_ghost(
                                        SharedString::from(format!("rr-del-{}", rr.id)),
                                        crate::i18n::t("删除"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.delete_route_rule(&id_del);
                                            cx.notify();
                                        }),
                                    )),
                            )
                    }))
                    .into_any_element()
            },
        ))
}

fn rule_kind_colors(kind: RuleKind) -> (gpui::Rgba, gpui::Rgba) {
    match kind {
        RuleKind::Domain => (theme::sys_blue(), theme::tint_blue()),
        RuleKind::DomainSuffix => (theme::sys_teal(), theme::tint_teal()),
        RuleKind::DomainKeyword => (theme::sys_indigo(), theme::tint_indigo()),
        RuleKind::IpCidr => (theme::sys_green(), theme::tint_green()),
        RuleKind::Port => (theme::sys_blue(), theme::tint_blue()),
        RuleKind::ProcessName => (theme::sys_indigo(), theme::tint_indigo()),
        RuleKind::RuleSet => (theme::sys_teal(), theme::tint_teal()),
        RuleKind::GeoSite => (theme::sys_amber(), theme::tint_amber()),
        RuleKind::GeoIp => (theme::sys_amber(), theme::tint_amber()),
    }
}

fn target_color(target: &str) -> gpui::Rgba {
    match target {
        "DIRECT" => theme::sys_green(),
        "BLOCK" => theme::sys_red(),
        _ => theme::sys_blue(),
    }
}
