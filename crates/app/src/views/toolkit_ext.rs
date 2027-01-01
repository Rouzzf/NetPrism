use crate::clash_api::format_bytes;
use crate::components::{
    button_primary, button_subtle, inset_group, mono_font, pill_badge, toggle_switch,
};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};

// =========================================================================
// 6. Continuous Ping & MTR Quality Monitor
// =========================================================================

pub fn render_mtr_ping_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let report = app.mtr_report.clone();
    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("MTR 持续路径监控 & Ping 抖动仪"),
            Some(crate::i18n::t("多轮 TCP 探测计算真实 Loss / Avg / Min / Max / Jitter，并联动 traceroute 定位跳点瓶颈").into()),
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
                        .child(div().flex_1().child(app.mtr_target_input.clone()))
                        .child(div().w(px(90.0)).child(app.mtr_port_input.clone()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(div().text_xs().text_color(theme::text_secondary()).child(crate::i18n::t("经代理")))
                                .child(toggle_switch(
                                    "mtr-via-proxy",
                                    app.mtr_via_proxy,
                                    cx.listener(|this, _, _, cx| {
                                        this.mtr_via_proxy = !this.mtr_via_proxy;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_primary(
                            "btn-run-mtr",
                            if app.mtr_running { crate::i18n::t("探测中...") } else { crate::i18n::t("开始 MTR 探测") },
                            cx.listener(|this, _, _, cx| {
                                this.run_mtr_probe(cx);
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
                        .gap_1p5()
                        .child(div().text_xs().text_color(theme::text_tertiary()).child(crate::i18n::t("快捷目标:")))
                        .children(["1.1.1.1", "8.8.8.8", "github.com"].into_iter().map(|t| {
                            button_subtle(
                                SharedString::from(format!("mtr-p-{}", t)),
                                t,
                                cx.listener(move |this, _, _, cx| {
                                    this.mtr_target_input
                                        .update(cx, |tf, cx| tf.set_value(t, cx));
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .children(report.into_iter().map(|rep| {
                    let avg_s = rep.avg_ms.map(|v| format!("{:.1} ms", v)).unwrap_or_else(|| "-".into());
                    let min_s = rep.min_ms.map(|v| format!("{:.1} ms", v)).unwrap_or_else(|| "-".into());
                    let max_s = rep.max_ms.map(|v| format!("{:.1} ms", v)).unwrap_or_else(|| "-".into());
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_2()
                                .child(kpi_chip(crate::i18n::t("丢包率"), format!("{:.0}%", rep.loss_pct), if rep.loss_pct > 0.0 { theme::sys_red() } else { theme::sys_green() }))
                                .child(kpi_chip(crate::i18n::t("平均 RTT"), avg_s, theme::sys_blue()))
                                .child(kpi_chip(crate::i18n::t("最小 RTT"), min_s, theme::sys_green()))
                                .child(kpi_chip(crate::i18n::t("最大 RTT"), max_s, theme::sys_amber()))
                                .child(kpi_chip(crate::i18n::t("抖动 Jitter"), format!("{:.1} ms", rep.jitter_ms), theme::sys_indigo())),
                        )
                        .child(
                            div()
                                .p_2p5()
                                .rounded_lg()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_secondary())
                                        .child(crate::i18n::t1("采样序列 ({0} 轮)", &(rep.samples.len()))),
                                )
                                .children(rep.samples.into_iter().map(|s| {
                                    let bar_ratio = s
                                        .rtt_ms
                                        .map(|m| (m as f32 / 300.0).clamp(0.04, 1.0))
                                        .unwrap_or(0.0);
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .whitespace_nowrap()
                                                .text_color(theme::text_secondary())
                                                .child(format!("#{}  {}", s.seq, s.detail)),
                                        )
                                        .child(
                                            div()
                                                .w(px(90.0))
                                                .h(px(5.0))
                                                .flex_shrink_0()
                                                .rounded_full()
                                                .bg(theme::bg_input())
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .w(gpui::relative(bar_ratio))
                                                        .h_full()
                                                        .rounded_full()
                                                        .bg(match s.rtt_ms {
                                                            Some(m) if m < 80 => theme::sys_green(),
                                                            Some(m) if m < 180 => theme::sys_amber(),
                                                            Some(_) => theme::sys_red(),
                                                            None => theme::sys_red(),
                                                        }),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .w(px(64.0))
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .text_right()
                                                .text_color(if s.rtt_ms.is_some() { theme::sys_green() } else { theme::sys_red() })
                                                .child(s.rtt_ms.map(|m| format!("{} ms", m)).unwrap_or_else(|| "TIMEOUT".into())),
                                        )
                                })),
                        )
                        .children((!rep.hops.is_empty()).then(|| {
                            div()
                                .p_2p5()
                                .rounded_lg()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme::text_secondary())
                                        .child(crate::i18n::t1("MTR 逐跳路由 ({0} 跳)", &(rep.hops.len()))),
                                )
                                .children(rep.hops.into_iter().map(|h| {
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .child(div().text_color(theme::text_primary()).child(format!("{:>2}.  {}", h.hop, h.host)))
                                        .child(
                                            div()
                                                .text_color(theme::text_secondary())
                                                .child(format!(
                                                    "loss {:.0}% · avg {} · jitter {:.1}ms",
                                                    h.loss_pct,
                                                    h.avg_ms.map(|v| format!("{:.1}ms", v)).unwrap_or_else(|| "*".into()),
                                                    h.jitter_ms
                                                )),
                                        )
                                }))
                        }))
                })),
        ))
}

// =========================================================================
// 7. HTTP Waterfall Profiler (httpstat) + Concurrent Benchmark (wrk)
// =========================================================================

pub fn render_http_bench_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let wf = app.waterfall_report.clone();
    let br = app.bench_report.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("HTTP 耗时瀑布 (httpstat) & 并发压测 (wrk)"),
            Some(crate::i18n::t("精准拆解 DNS / TCP / TLS / TTFB / Transfer 耗时，并执行安全头审计与 QPS / P99 压测").into()),
            div()
                .p_3()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().min_w(px(260.0)).child(app.bench_url_input.clone()))
                        .child(div().w(px(72.0)).child(app.bench_conc_input.clone()))
                        .child(div().w(px(78.0)).child(app.bench_total_input.clone()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(div().text_xs().text_color(theme::text_secondary()).child(crate::i18n::t("经代理")))
                                .child(toggle_switch(
                                    "bench-via-proxy",
                                    app.bench_via_proxy,
                                    cx.listener(|this, _, _, cx| {
                                        this.bench_via_proxy = !this.bench_via_proxy;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_subtle(
                            "btn-run-wf",
                            if app.waterfall_running { crate::i18n::t("分析中...") } else { crate::i18n::t("瀑布 + 安全审计") },
                            cx.listener(|this, _, _, cx| {
                                this.run_http_waterfall_probe(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_primary(
                            "btn-run-bench",
                            if app.bench_running { crate::i18n::t("压测中...") } else { crate::i18n::t("开始压测") },
                            cx.listener(|this, _, _, cx| {
                                this.run_http_bench_probe(cx);
                                cx.notify();
                            }),
                        )),
                )
                .children(wf.into_iter().map(|res| match res {
                    Ok(r) => {
                        let denom = r.total_ms.max(1) as f32;
                        div()
                            .p_3()
                            .rounded_lg()
                            .bg(theme::bg_elevated())
                            .border_1()
                            .border_color(theme::border_hairline())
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
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text_primary())
                                            .child(format!("{} HTTP {} · {} · {} ms", r.http_version, r.status, format_bytes(r.body_bytes as u64), r.total_ms)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .flex_shrink_0()
                                            .child({
                                                let grade = if r.security_score >= 85 {
                                                    "A"
                                                } else if r.security_score >= 70 {
                                                    "B"
                                                } else if r.security_score >= 50 {
                                                    "C"
                                                } else {
                                                    "D"
                                                };
                                                let (gfg, gbg) = if r.security_score >= 70 {
                                                    (theme::sys_green(), theme::tint_green())
                                                } else if r.security_score >= 50 {
                                                    (theme::sys_amber(), theme::tint_amber())
                                                } else {
                                                    (theme::sys_red(), theme::tint_red())
                                                };
                                                pill_badge(format!("Grade {}", grade), gfg, gbg)
                                            })
                                            .child(pill_badge(
                                                crate::i18n::t1("安全评分 {0} / 100", &(r.security_score)),
                                                if r.security_score >= 70 { theme::sys_green() } else { theme::sys_amber() },
                                                if r.security_score >= 70 { theme::tint_green() } else { theme::tint_amber() },
                                            )),
                                    ),
                            )
                            .child(wf_bar("DNS", r.dns_ms, denom, theme::sys_blue()))
                            .child(wf_bar("TCP", r.tcp_ms, denom, theme::sys_indigo()))
                            .child(wf_bar("TLS", r.tls_ms, denom, theme::sys_indigo()))
                            .child(wf_bar("TTFB", r.ttfb_ms, denom, theme::sys_amber()))
                            .child(wf_bar("Transfer", r.transfer_ms, denom, theme::sys_green()))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap_1p5()
                                    .children(r.security_checks.into_iter().map(|(k, ok, msg)| {
                                        pill_badge(
                                            format!("{} {} ({})", if ok { "✓" } else { "!" }, k, msg.chars().take(24).collect::<String>()),
                                            if ok { theme::sys_green() } else { theme::sys_amber() },
                                            if ok { theme::tint_green() } else { theme::tint_amber() },
                                        )
                                    })),
                            )
                            .into_any_element()
                    }
                    Err(e) => div()
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("瀑布分析失败: {0}", &(e)))
                        .into_any_element(),
                }))
                .children(br.into_iter().map(|res| match res {
                    Ok(b) => div()
                        .p_3()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_2()
                                .child(kpi_chip("QPS", format!("{:.1}", b.qps), theme::sys_green()))
                                .child(kpi_chip(crate::i18n::t("成功 / 失败"), format!("{} / {}", b.ok_count, b.err_count), if b.err_count == 0 { theme::sys_green() } else { theme::sys_red() }))
                                .child(kpi_chip("P50", format!("{:.1} ms", b.p50_ms), theme::sys_blue()))
                                .child(kpi_chip("P90", format!("{:.1} ms", b.p90_ms), theme::sys_indigo()))
                                .child(kpi_chip("P99", format!("{:.1} ms", b.p99_ms), theme::sys_amber()))
                                .child(kpi_chip(crate::i18n::t("总吞吐"), format_bytes(b.total_bytes as u64), theme::sys_indigo())),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_1p5()
                                .children(b.status_counts.into_iter().map(|(code, cnt)| {
                                    pill_badge(
                                        format!("HTTP {} × {}", code, cnt),
                                        if (200..400).contains(&code) { theme::sys_green() } else { theme::sys_red() },
                                        if (200..400).contains(&code) { theme::tint_green() } else { theme::tint_red() },
                                    )
                                })),
                        )
                        .into_any_element(),
                    Err(e) => div()
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("压测失败: {0}", &(e)))
                        .into_any_element(),
                })),
        ))
}

// =========================================================================
// 8. Interactive WebSocket & SSE Debug Client
// =========================================================================

pub fn render_ws_sse_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let ws_on = app.ws_handle.is_some();
    let sse_on = app.sse_handle.is_some();
    let ws_msgs = app.ws_messages.read().map(|g| g.clone()).unwrap_or_default();
    let sse_evs = app.sse_events.read().map(|g| g.clone()).unwrap_or_default();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("WebSocket / SSE 交互调试台 (websocat equivalent)"),
            Some(crate::i18n::t("实时双向收发 WS 文本/JSON/Ping 帧，或订阅 AI/服务端 SSE 事件流").into()),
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
                        .child(div().flex_1().child(app.ws_url_input.clone()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(div().text_xs().text_color(theme::text_secondary()).child(crate::i18n::t("经代理")))
                                .child(toggle_switch(
                                    "ws-via-proxy",
                                    app.ws_via_proxy,
                                    cx.listener(|this, _, _, cx| {
                                        this.ws_via_proxy = !this.ws_via_proxy;
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(button_primary(
                            "btn-ws-toggle",
                            if ws_on {
                                crate::i18n::t("断开 WS")
                            } else if app.ws_connecting {
                                crate::i18n::t("连接中...")
                            } else {
                                crate::i18n::t("连接 WS")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_ws_client(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-sse-toggle",
                            if sse_on {
                                crate::i18n::t("停止 SSE")
                            } else if app.sse_connecting {
                                crate::i18n::t("连接中...")
                            } else {
                                crate::i18n::t("监听 SSE")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_sse_client(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-ws-clear",
                            crate::i18n::t("清空日志"),
                            cx.listener(|this, _, _, cx| {
                                if let Ok(mut g) = this.ws_messages.write() {
                                    g.clear();
                                }
                                if let Ok(mut g) = this.sse_events.write() {
                                    g.clear();
                                }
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
                        .child(div().flex_1().child(app.ws_send_input.clone()))
                        .child(button_primary(
                            "btn-ws-send",
                            crate::i18n::t("发送帧"),
                            cx.listener(|this, _, _, cx| {
                                this.send_ws_text_now(cx);
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-ws-ping",
                            "Ping",
                            cx.listener(|this, _, _, cx| {
                                this.send_ws_ping_now();
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .id("ws-msg-log")
                        .max_h(px(240.0))
                        .overflow_y_scroll()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .gap_1()
                        .children(ws_msgs.into_iter().rev().take(60).map(|m| {
                            let color = match m.direction.as_str() {
                                "OUT" => theme::sys_blue(),
                                "IN" => theme::sys_green(),
                                _ => theme::text_tertiary(),
                            };
                            div()
                                .font_family(mono_font())
                                .text_xs()
                                .text_color(color)
                                .child(format!("[{}] {} ({})  {}", m.timestamp, m.direction, m.kind, m.payload))
                        }))
                        .children(sse_evs.into_iter().rev().take(40).map(|ev| {
                            div()
                                .font_family(mono_font())
                                .text_xs()
                                .text_color(theme::sys_indigo())
                                .child(format!("SSE [{}] {}", ev.event, ev.pretty_json.unwrap_or(ev.data)))
                        })),
                ),
        ))
}

// =========================================================================
// 9. Local Webhook Receiver & LAN Static File Server
// =========================================================================

pub fn render_local_srv_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let running = app.local_srv_handle.is_some();
    let is_static = app.local_srv_mode_static;
    let hits = app.webhook_hits.read().map(|g| g.clone()).unwrap_or_default();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("本地 Webhook 接收器 & 局域网文件服务"),
            Some(crate::i18n::t("一键拉起回调捕获服务（可直接导入 Repeater）或安全静态目录共享").into()),
            div()
                .p_3()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(button_subtle(
                            "btn-ls-mode-wh",
                            if !is_static { crate::i18n::t("● Webhook 接收") } else { crate::i18n::t("Webhook 接收") },
                            cx.listener(|this, _, _, cx| {
                                this.local_srv_mode_static = false;
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-ls-mode-sf",
                            if is_static { crate::i18n::t("● 静态文件共享") } else { crate::i18n::t("静态文件共享") },
                            cx.listener(|this, _, _, cx| {
                                this.local_srv_mode_static = true;
                                cx.notify();
                            }),
                        ))
                        .child(div().w(px(96.0)).child(app.local_srv_port_input.clone()))
                        .child(button_primary(
                            "btn-ls-toggle",
                            if running { crate::i18n::t("停止服务") } else { crate::i18n::t("启动服务") },
                            cx.listener(|this, _, _, cx| {
                                this.toggle_local_server(cx);
                                cx.notify();
                            }),
                        ))
                        .children(app.local_srv_addr.clone().map(|url| {
                            let url_cp = url.clone();
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(pill_badge(url, theme::sys_green(), theme::tint_green()))
                                .child(button_subtle(
                                    "btn-ls-copy",
                                    crate::i18n::t("复制地址"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.copy_text(url_cp.clone(), crate::i18n::t("本地服务地址"), cx);
                                        cx.notify();
                                    }),
                                ))
                        }))
                        .child(button_subtle(
                            "btn-ls-clear",
                            crate::i18n::t("清空记录"),
                            cx.listener(|this, _, _, cx| {
                                if let Ok(mut g) = this.webhook_hits.write() {
                                    g.clear();
                                }
                                cx.notify();
                            }),
                        )),
                )
                .child(if is_static {
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().flex_1().child(app.local_srv_dir_input.clone()))
                        .child(button_subtle(
                            "btn-ls-pickdir",
                            crate::i18n::t("选择目录"),
                            cx.listener(|this, _, _, cx| {
                                this.pick_local_srv_dir(cx);
                                cx.notify();
                            }),
                        ))
                        .into_any_element()
                } else {
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().w(px(90.0)).child(app.local_srv_status_input.clone()))
                        .child(div().flex_1().child(app.local_srv_body_input.clone()))
                        .into_any_element()
                })
                .child(
                    div()
                        .id("webhook-hits-list")
                        .max_h(px(220.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .children(hits.into_iter().rev().take(40).map(|h| {
                            let hc = h.clone();
                            div()
                                .p_2()
                                .rounded_lg()
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_hairline())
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
                                        .child(
                                            div()
                                                .font_family(mono_font())
                                                .text_xs()
                                                .text_color(theme::text_primary())
                                                .child(format!("#{} [{}] {} {}  ← {}", h.id, h.timestamp, h.method, h.path, h.remote_addr)),
                                        )
                                        .children((!h.body.is_empty()).then(|| {
                                            div()
                                                .font_family(mono_font())
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(h.body.chars().take(120).collect::<String>())
                                        })),
                                )
                                .child(button_subtle(
                                    SharedString::from(format!("wh-rep-{}", h.id)),
                                    crate::i18n::t("送入 Repeater"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.send_webhook_hit_to_repeater(&hc, cx);
                                        cx.notify();
                                    }),
                                ))
                        })),
                ),
        ))
}

// =========================================================================
// 10. CIDR Subnet Calculator & RDAP / WHOIS Intel
// =========================================================================

pub fn render_cidr_rdap_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cidr_res = app.cidr_result.clone();
    let contains = app.cidr_contains_result.clone();
    let rdap_res = app.rdap_result.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("IPv4 / IPv6 CIDR 子网计算器 & IP 归属检测"),
            Some(crate::i18n::t("离线毫秒级计算掩码、网络段、广播地址、可用主机数，写分流规则利器").into()),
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
                        .child(div().flex_1().child(app.cidr_input.clone()))
                        .child(div().flex_1().child(app.cidr_check_ip_input.clone()))
                        .child(button_primary(
                            "btn-cidr-calc",
                            crate::i18n::t("计算 / 检测"),
                            cx.listener(|this, _, _, cx| {
                                this.run_cidr_calc(cx);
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
                        .gap_1p5()
                        .child(div().text_xs().text_color(theme::text_tertiary()).child(crate::i18n::t("常用网段:")))
                        .children(["10.0.0.0/8", "192.168.1.0/24", "198.18.0.0/15", "2001:db8::/32"].into_iter().map(|c| {
                            button_subtle(
                                SharedString::from(format!("cidr-p-{}", c)),
                                c,
                                cx.listener(move |this, _, _, cx| {
                                    this.cidr_input.update(cx, |tf, cx| tf.set_value(c, cx));
                                    this.run_cidr_calc(cx);
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .children(contains.map(|msg| {
                    let ok = msg.starts_with('✓');
                    pill_badge(
                        msg,
                        if ok { theme::sys_green() } else { theme::sys_amber() },
                        if ok { theme::tint_green() } else { theme::tint_amber() },
                    )
                }))
                .children(cidr_res.into_iter().map(|res| match res {
                    Ok(c) => div()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(kpi_chip(crate::i18n::t("协议族"), c.family, theme::sys_blue()))
                        .child(kpi_chip(crate::i18n::t("网络地址"), c.network, theme::sys_indigo()))
                        .child(kpi_chip(crate::i18n::t("广播/结束"), c.broadcast, theme::sys_indigo()))
                        .child(kpi_chip(crate::i18n::t("可用范围"), format!("{} ~ {}", c.first_host, c.last_host), theme::sys_green()))
                        .child(kpi_chip(crate::i18n::t("子网掩码"), c.netmask, theme::text_primary()))
                        .child(kpi_chip(crate::i18n::t("可用主机数"), c.host_count, theme::sys_amber()))
                        .into_any_element(),
                    Err(e) => div()
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("计算失败: {0}", &(e)))
                        .into_any_element(),
                })),
        ))
        .child(inset_group(
            crate::i18n::t("RDAP / WHOIS 域名与 IP 情报查询"),
            Some(crate::i18n::t("直查 rdap.org 权威注册机构信息（ASN / 国家 / 注册状态）").into()),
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
                        .child(div().flex_1().child(app.rdap_query_input.clone()))
                        .child(button_primary(
                            "btn-run-rdap",
                            if app.rdap_running { crate::i18n::t("查询中...") } else { crate::i18n::t("查询 RDAP") },
                            cx.listener(|this, _, _, cx| {
                                this.run_rdap_lookup(cx);
                                cx.notify();
                            }),
                        )),
                )
                .children(rdap_res.into_iter().map(|res| match res {
                    Ok(r) => div()
                        .p_2p5()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(format!("[{}] {}  |  Name: {}  |  Handle: {}  |  Country: {}  |  Status: {}", r.kind, r.query, r.name, r.handle, r.country, r.status)),
                        )
                        .child(
                            div()
                                .font_family(mono_font())
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child(r.raw_summary),
                        )
                        .into_any_element(),
                    Err(e) => div()
                        .text_xs()
                        .text_color(theme::sys_red())
                        .child(crate::i18n::t1("RDAP 查询失败: {0}", &(e)))
                        .into_any_element(),
                })),
        ))
}

// =========================================================================
// 11. LAN Host Discovery & Wake-on-LAN
// =========================================================================

pub fn render_lan_wol_pane(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let hosts = app.lan_hosts.clone();
    div()
        .flex()
        .flex_col()
        .gap_4()
        .child(inset_group(
            crate::i18n::t("Wake-on-LAN 远程唤醒"),
            Some(crate::i18n::t("向局域网发送 102 字节 Magic Packet 唤醒 NAS / 工作站 / 主机").into()),
            div()
                .p_3()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(div().flex_1().child(app.wol_mac_input.clone()))
                .child(div().w(px(160.0)).child(app.wol_bcast_input.clone()))
                .child(button_primary(
                    "btn-send-wol",
                    crate::i18n::t("发送唤醒魔术包"),
                    cx.listener(|this, _, _, cx| {
                        this.send_wol_now(cx);
                        cx.notify();
                    }),
                )),
        ))
        .child(inset_group(
            crate::i18n::t("局域网活跃设备发现 (ARP + 端口探测)"),
            Some(crate::i18n::t1("已发现 {0} 台设备 · 自动识别 Apple / Synology / QNAP / Pi / VM 厂商", &(hosts.len())).into()),
            div()
                .p_3()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .child(button_primary(
                            "btn-lan-scan",
                            if app.lan_scanning { crate::i18n::t("扫描中...") } else { crate::i18n::t("扫描局域网设备") },
                            cx.listener(|this, _, _, cx| {
                                this.run_lan_discovery();
                                cx.notify();
                            }),
                        )),
                )
                .children(hosts.into_iter().enumerate().map(|(idx, h)| {
                    let mac_fill = h.mac.clone();
                    let ports_s = if h.open_ports.is_empty() {
                        "-".to_string()
                    } else {
                        h.open_ports
                            .iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    div()
                        .p_2()
                        .rounded_lg()
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_3()
                                .font_family(mono_font())
                                .text_xs()
                                .child(div().w(px(120.0)).text_color(theme::text_primary()).child(h.ip))
                                .child(div().w(px(140.0)).text_color(theme::text_secondary()).child(h.mac))
                                .child(pill_badge(h.vendor, theme::sys_blue(), theme::tint_blue()))
                                .child(div().text_color(theme::text_tertiary()).child(crate::i18n::t1("开放端口: {0}", &(ports_s)))),
                        )
                        .child(button_subtle(
                            SharedString::from(format!("wol-fill-{}-{}", idx, mac_fill)),
                            crate::i18n::t("填入唤醒 MAC"),
                            cx.listener(move |this, _, _, cx| {
                                this.wol_mac_input
                                    .update(cx, |tf, cx| tf.set_value(mac_fill.clone(), cx));
                                cx.notify();
                            }),
                        ))
                })),
        ))
}

// =========================================================================
// Shared helpers
// =========================================================================

fn kpi_chip(label: &'static str, value: String, color: gpui::Rgba) -> impl IntoElement {
    div()
        .px_2p5()
        .py_1p5()
        .rounded_lg()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .flex()
        .flex_col()
        .gap_0p5()
        .child(div().text_xs().text_color(theme::text_tertiary()).child(label))
        .child(
            div()
                .font_family(mono_font())
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(value),
        )
}

fn wf_bar(label: &'static str, ms: u64, total_ms: f32, color: gpui::Rgba) -> impl IntoElement {
    let pct = ((ms as f32 / total_ms) * 100.0).clamp(if ms > 0 { 2.0 } else { 0.0 }, 100.0);
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(div().w(px(64.0)).text_xs().text_color(theme::text_secondary()).child(label))
        .child(
            div()
                .flex_1()
                .h(px(10.0))
                .rounded_md()
                .bg(theme::bg_pill())
                .overflow_hidden()
                .child(div().h_full().w(gpui::relative(pct / 100.0)).rounded_md().bg(color)),
        )
        .child(
            div()
                .w(px(58.0))
                .font_family(mono_font())
                .text_xs()
                .text_color(theme::text_primary())
                .child(format!("{} ms", ms)),
        )
}
