use crate::components::{button_subtle, inset_group, mono_font, pill_badge};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use netprism_mitm::LogLevel;

pub fn render_logs(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let query = app
        .log_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let lvl_filter = app.log_level_filter;
    let src_filter = app.log_source_filter.clone();

    let all_entries = app.log_hub.entries();
    let filtered: Vec<_> = all_entries
        .into_iter()
        .filter(|e| lvl_filter.map(|l| e.level == l).unwrap_or(true))
        .filter(|e| {
            src_filter
                .as_deref()
                .map(|s| e.source.eq_ignore_ascii_case(s))
                .unwrap_or(true)
        })
        .filter(|e| {
            query.is_empty()
                || e.message.to_ascii_lowercase().contains(&query)
                || e.source.to_ascii_lowercase().contains(&query)
        })
        .take(300)
        .collect();

    let copy_dump = filtered
        .iter()
        .map(|e| {
            let ts = chrono::DateTime::from_timestamp_millis(e.timestamp_ms)
                .map(|dt| dt.with_timezone(&chrono::Local).format("%H:%M:%S%.3f").to_string())
                .unwrap_or_default();
            format!("{} [{}] [{}] {}", ts, e.source, e.level.label(), e.message)
        })
        .collect::<Vec<_>>()
        .join("\n");

    div()
        .flex()
        .flex_col()
        .gap_4()
        // Filter toolbar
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
                        .items_center()
                        .gap_1p5()
                        .child(source_chip("log-src-all", crate::i18n::t("全部来源"), None, &src_filter, cx))
                        .child(source_chip(
                            "log-src-sb",
                            "sing-box",
                            Some("sing-box"),
                            &src_filter,
                            cx,
                        ))
                        .child(source_chip(
                            "log-src-mitm",
                            "MITM",
                            Some("MITM"),
                            &src_filter,
                            cx,
                        ))
                        .child(source_chip(
                            "log-src-sys",
                            "System",
                            Some("System"),
                            &src_filter,
                            cx,
                        ))
                        .child(div().w(px(8.0)))
                        .child(level_chip("log-lvl-all", crate::i18n::t("全部级别"), None, lvl_filter, cx))
                        .child(level_chip(
                            "log-lvl-info",
                            "INFO",
                            Some(LogLevel::Info),
                            lvl_filter,
                            cx,
                        ))
                        .child(level_chip(
                            "log-lvl-warn",
                            "WARN",
                            Some(LogLevel::Warn),
                            lvl_filter,
                            cx,
                        ))
                        .child(level_chip(
                            "log-lvl-err",
                            "ERROR",
                            Some(LogLevel::Error),
                            lvl_filter,
                            cx,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1p5()
                        .child(button_subtle(
                            "btn-logs-copy",
                            crate::i18n::t("复制全部"),
                            cx.listener(move |this, _, _, cx| {
                                this.copy_text(copy_dump.clone(), crate::i18n::t("日志"), cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-logs-clear",
                            crate::i18n::t("清空日志"),
                            cx.listener(|this, _, _, cx| {
                                this.log_hub.clear();
                                this.last_log_len = 0;
                                this.status_banner = crate::i18n::t("已清空运行日志").into();
                                cx.notify();
                            }),
                        )),
                ),
        )
        .child(app.log_search_input.clone())
        .child(inset_group(
            crate::i18n::t1("实时运行日志 ({0})", &(filtered.len())),
            Some(crate::i18n::t("汇总 sing-box 核心 stdout/stderr、MITM 引擎与系统事件（最多保留 1000 条）").into()),
            if filtered.is_empty() {
                div()
                    .p_5()
                    .text_xs()
                    .text_color(theme::text_tertiary())
                    .child(crate::i18n::t("暂无匹配的日志记录。"))
                    .into_any_element()
            } else {
                div()
                    .id("logs-scroll-list")
                    .max_h(px(560.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .children(filtered.into_iter().enumerate().map(|(i, e)| {
                        let ts = chrono::DateTime::from_timestamp_millis(e.timestamp_ms)
                            .map(|dt| {
                                dt.with_timezone(&chrono::Local)
                                    .format("%H:%M:%S%.3f")
                                    .to_string()
                            })
                            .unwrap_or_default();
                        let (lfg, lbg) = match e.level {
                            LogLevel::Error => (theme::sys_red(), theme::tint_red()),
                            LogLevel::Warn => (theme::sys_amber(), theme::tint_amber()),
                            LogLevel::Info => (theme::sys_blue(), theme::tint_blue()),
                            LogLevel::Debug => (theme::text_tertiary(), theme::bg_pill()),
                        };
                        let (sfg, sbg) = match e.source.as_str() {
                            "sing-box" => (theme::sys_teal(), theme::tint_teal()),
                            "MITM" => (theme::sys_indigo(), theme::tint_indigo()),
                            _ => (theme::sys_green(), theme::tint_green()),
                        };
                        div()
                            .px_3()
                            .py_1p5()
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
                            .gap_2()
                            .font_family(mono_font())
                            .text_xs()
                            .overflow_hidden()
                            .child(
                                div()
                                    .w(px(98.0))
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .text_color(theme::text_tertiary())
                                    .child(ts),
                            )
                            .child(pill_badge(e.level.label(), lfg, lbg))
                            .child(pill_badge(e.source, sfg, sbg))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_color(theme::text_primary())
                                    .child(e.message),
                            )
                    }))
                    .into_any_element()
            },
        ))
}

fn source_chip(
    id: &'static str,
    label: &'static str,
    target: Option<&'static str>,
    current: &Option<String>,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let active = current.as_deref() == target;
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
        .on_click(cx.listener(move |this, _, _, cx| {
            this.log_source_filter = target.map(|s| s.to_string());
            cx.notify();
        }))
        .child(label)
}

fn level_chip(
    id: &'static str,
    label: &'static str,
    target: Option<LogLevel>,
    current: Option<LogLevel>,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let active = current == target;
    div()
        .id(SharedString::from(id))
        .px_2()
        .py_1()
        .rounded_md()
        .bg(if active {
            theme::bg_segmented_active()
        } else {
            theme::bg_pill()
        })
        .border_1()
        .border_color(if active {
            theme::border_focus()
        } else {
            theme::border_hairline()
        })
        .text_xs()
        .text_color(if active {
            theme::text_primary()
        } else {
            theme::text_secondary()
        })
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.log_level_filter = target;
            cx.notify();
        }))
        .child(label)
}
