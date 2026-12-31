use crate::charts::throughput_chart;
use crate::clash_api::format_rate;
use crate::components::{control_center_tile, mono_font, pill_badge, toggle_switch};
use crate::icons::{IconKind, icon};
use crate::state::{ActiveTab, NetPrismApp, ToolkitSubTab};
use crate::theme;
use gpui::{
    AnyWindowHandle, App, Bounds, Context, Entity, FontWeight, Global, InteractiveElement,
    IntoElement, KeyDownEvent, ObjectFit, ParentElement, Render, SharedString,
    StatefulInteractiveElement, Styled, StyledImage, Subscription, Window,
    WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, div, img, point,
    prelude::*, px, size,
};
use netprism_core::{InboundMode, ProxyMode};
use std::time::Instant;

const POPOVER_W: f32 = 372.0;
const POPOVER_H: f32 = 620.0;

#[derive(Default)]
pub struct PopoverWindowSlot {
    pub handle: Option<AnyWindowHandle>,
    pub last_closed: Option<Instant>,
}
impl Global for PopoverWindowSlot {}

pub fn toggle_tray_popover(
    cx: &mut App,
    entity: Entity<NetPrismApp>,
    anchor_x: f32,
    anchor_y: f32,
) {
    let existing = cx.default_global::<PopoverWindowSlot>().handle.take();
    if let Some(existing) = existing {
        let _ = existing.update(cx, |_, window, _| {
            window.remove_window();
        });
        cx.default_global::<PopoverWindowSlot>().last_closed = Some(Instant::now());
        return;
    }
    if let Some(closed_at) = cx.default_global::<PopoverWindowSlot>().last_closed {
        if closed_at.elapsed().as_millis() < 180 {
            return;
        }
    }

    let max_x = cx
        .primary_display()
        .map(|d| f32::from(d.bounds().size.width))
        .unwrap_or(1440.0);
    let win_x = (anchor_x - POPOVER_W * 0.5).clamp(12.0, (max_x - POPOVER_W - 12.0).max(12.0));
    let win_y = (anchor_y + 6.0).max(24.0);
    let bounds = Bounds {
        origin: point(px(win_x), px(win_y)),
        size: size(px(POPOVER_W), px(POPOVER_H)),
    };

    let app_clone = entity.clone();
    let opening = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: None,
            focus: true,
            show: true,
            kind: WindowKind::PopUp,
            is_movable: false,
            is_resizable: false,
            is_minimizable: false,
            window_background: WindowBackgroundAppearance::Blurred,
            ..Default::default()
        },
        move |window, cx| cx.new(|cx| TrayPopoverView::new(app_clone, window, cx)),
    );
    cx.spawn(async move |cx| {
        if let Ok(win_handle) = opening.await {
            let _ = cx.update(|cx| {
                let slot = cx.default_global::<PopoverWindowSlot>();
                slot.handle = Some(win_handle.into());
                cx.activate(true);
            });
        }
    })
    .detach();
}

pub struct TrayPopoverView {
    app: Entity<NetPrismApp>,
    _subs: Vec<Subscription>,
}

impl TrayPopoverView {
    fn new(app: Entity<NetPrismApp>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let sub_app = cx.observe(&app, |_, _, cx| cx.notify());
        let sub_act = cx.observe_window_activation(window, |_, window, cx| {
            if !window.is_window_active() {
                let slot = cx.default_global::<PopoverWindowSlot>();
                slot.handle = None;
                slot.last_closed = Some(Instant::now());
                window.remove_window();
            }
        });
        Self {
            app,
            _subs: vec![sub_app, sub_act],
        }
    }

    fn dismiss(window: &mut Window, cx: &mut App) {
        let slot = cx.default_global::<PopoverWindowSlot>();
        slot.handle = None;
        slot.last_closed = Some(Instant::now());
        window.remove_window();
    }

    fn open_main_and_focus(
        app_ent: Entity<NetPrismApp>,
        tab: Option<ActiveTab>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(t) = tab {
            app_ent.update(cx, |a, cx| {
                a.active_tab = t;
                if t == ActiveTab::Toolkit {
                    a.toolkit_sub_tab = ToolkitSubTab::Radar;
                    if a.listening_ports.is_empty() && !a.radar_loading {
                        a.refresh_network_radar();
                    }
                }
                cx.notify();
            });
        }
        Self::dismiss(window, cx);
        let has_main = cx
            .windows()
            .iter()
            .any(|w| w.window_id() != window.window_handle().window_id());
        if !has_main {
            crate::open_main_window(cx, app_ent);
        } else {
            cx.activate(true);
        }
    }
}

fn render_custom_tray_tile(
    app_ref: &NetPrismApp,
    key: &str,
    ae: Entity<NetPrismApp>,
) -> gpui::AnyElement {
    match key {
        "sys_proxy" => {
            let on = app_ref.system_proxy_applied;
            control_center_tile(
                "pop-tile-sys",
                IconKind::Dns,
                crate::i18n::t("系统代理"),
                format!("127.0.0.1:{}", app_ref.config.mixed_port),
                on,
                theme::sys_blue(),
                theme::tint_blue(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_system_proxy_os();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "tun" => {
            let on = app_ref.config.proxy_enabled
                && matches!(
                    app_ref.config.inbound_mode,
                    InboundMode::Tun | InboundMode::Mixed
                );
            control_center_tile(
                "pop-tile-tun",
                IconKind::Zap,
                crate::i18n::t("增强模式 TUN"),
                crate::i18n::t("全应用零死锁接管"),
                on,
                theme::sys_green(),
                theme::tint_green(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_tun();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "mitm" => {
            let on = app_ref.mitm_handle.is_some();
            control_center_tile(
                "pop-tile-mitm",
                IconKind::Capture,
                crate::i18n::t("MITM 抓包"),
                if on { crate::i18n::t("监听抓包中") } else { "HTTP/S/DNS" },
                on,
                theme::sys_amber(),
                theme::tint_amber(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_mitm();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "rewrite" => {
            let on = app_ref.mitm_handle.is_some() && app_ref.config.rewrite_enabled;
            control_center_tile(
                "pop-tile-rw",
                IconKind::Modules,
                crate::i18n::t("Rewrite 改写"),
                crate::i18n::t1("{0} 条规则", &(app_ref.config.rewrite_rules.len())),
                on,
                theme::sys_indigo(),
                theme::tint_indigo(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_rewrite_global();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "fake_ip" => {
            let on = app_ref.config.dns.fake_ip_enabled;
            control_center_tile(
                "pop-tile-fakeip",
                IconKind::Activity,
                crate::i18n::t("Fake-IP 加速"),
                app_ref.config.dns.fake_ip_inet4_range.clone(),
                on,
                theme::sys_teal(),
                theme::tint_teal(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_fake_ip();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "ssh_guard" => {
            let on = app_ref.config.tun.bypass_sniff_server_first;
            control_center_tile(
                "pop-tile-ssh",
                IconKind::Shield,
                crate::i18n::t("SSH 防死锁"),
                crate::i18n::t("Termius/DB 免嗅探"),
                on,
                theme::sys_green(),
                theme::tint_green(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_tun_bypass_sniff();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        "chaos" => {
            let on = app_ref.config.chaos.enabled;
            control_center_tile(
                "pop-tile-chaos",
                IconKind::Sparkles,
                crate::i18n::t("弱网模拟"),
                format!("+{}ms / {}%", app_ref.config.chaos.delay_ms, app_ref.config.chaos.drop_percent),
                on,
                theme::sys_red(),
                theme::tint_red(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_chaos();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
        _ => {
            let on = app_ref.config.allow_lan;
            control_center_tile(
                "pop-tile-lan",
                IconKind::Dns,
                crate::i18n::t("局域网共享"),
                app_ref.lan_ip.clone().unwrap_or_else(|| "0.0.0.0".into()),
                on,
                theme::sys_blue(),
                theme::tint_blue(),
                move |_, _, cx| {
                    ae.update(cx, |a, cx| {
                        a.toggle_allow_lan();
                        cx.notify();
                    });
                },
            )
            .into_any_element()
        }
    }
}

impl Render for TrayPopoverView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let app_ref = self.app.read(cx);
        let proxy_on = app_ref.config.proxy_enabled;
        let profile_name = app_ref.profile_store.active_name().to_string();
        let mode = app_ref.config.mode;
        let up_rate = format_rate(app_ref.up_speed_bps);
        let down_rate = format_rate(app_ref.down_speed_bps);
        let active_conns = app_ref.active_connections.len();
        let samples = app_ref.traffic_history.snapshot();
        let show_chart = app_ref.config.ui.tray_show_chart;
        let show_policy = app_ref.config.ui.tray_show_policy;
        let tray_tiles = app_ref.config.ui.tray_tiles.clone();
        let wp_path = app_ref.active_wallpaper_path();
        let exit_ip = app_ref
            .exit_ip_info
            .as_ref()
            .map(|i| i.proxy_ip.clone());
        let profiles = app_ref.profile_store.profiles.clone();
        let active_profile_id = app_ref.profile_store.active_id.clone();
        let groups: Vec<_> = app_ref.config.policy_groups.clone();
        let all_nodes: Vec<_> = app_ref.config.nodes.clone();
        let latency_map: std::collections::HashMap<String, Option<u32>> = app_ref
            .config
            .nodes
            .iter()
            .map(|n| (n.tag.clone(), n.latency_ms))
            .collect();
        let app_ent = self.app.clone();

        let tiles_el: Vec<gpui::AnyElement> = tray_tiles
            .iter()
            .take(4)
            .map(|k| render_custom_tray_tile(app_ref, k, app_ent.clone()))
            .collect();

        let mut tile_rows = Vec::new();
        let mut iter = tiles_el.into_iter();
        while let Some(first) = iter.next() {
            let mut row = div().flex().flex_row().gap_2().child(first);
            if let Some(second) = iter.next() {
                row = row.child(second);
            }
            tile_rows.push(row);
        }

        div()
            .id("surge-popover-root")
            .relative()
            .size_full()
            .font_family(theme::ui_font())
            .overflow_hidden()
            .bg(theme::bg_popover())
            .border_1()
            .border_color(theme::border_hairline())
            .rounded_2xl()
            .on_key_down(cx.listener(|_, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key.as_str() == "escape" {
                    Self::dismiss(window, cx);
                }
            }))
            // Optional active wallpaper behind popover
            .children(wp_path.into_iter().map(|p| {
                div()
                    .absolute()
                    .inset_0()
                    .child(img(p).object_fit(ObjectFit::Cover).size_full())
                    .child(div().absolute().inset_0().bg(theme::wallpaper_scrim()))
            }))
            .child(
                div()
                    .relative()
                    .size_full()
                    .p_3p5()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .gap_2p5()
                    .child(
                        div()
                            .id("popover-body-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            // 1. Header
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_2p5()
                                            .child(
                                                div()
                                                    .w(px(36.0))
                                                    .h(px(36.0))
                                                    .flex_shrink_0()
                                                    .rounded_full()
                                                    .bg(if proxy_on {
                                                        theme::sys_green()
                                                    } else {
                                                        theme::sys_blue()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .child(icon(
                                                        IconKind::Shield,
                                                        19.0,
                                                        theme::text_on_color(if proxy_on {
                                                            theme::sys_green()
                                                        } else {
                                                            theme::sys_blue()
                                                        }),
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_0p5()
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex()
                                                            .flex_row()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(
                                                                div()
                                                                    .flex_shrink_0()
                                                                    .text_sm()
                                                                    .font_weight(FontWeight::SEMIBOLD)
                                                                    .text_color(theme::text_primary())
                                                                    .child("NetPrism"),
                                                            )
                                                            .child(
                                                                div()
                                                                    .min_w_0()
                                                                    .max_w(px(140.0))
                                                                    .truncate()
                                                                    .px_2()
                                                                    .py(px(2.0))
                                                                    .rounded_full()
                                                                    .bg(theme::bg_pill())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(theme::text_secondary())
                                                                    .child(profile_name),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(if proxy_on {
                                                                theme::sys_green()
                                                            } else {
                                                                theme::text_tertiary()
                                                            })
                                                            .child(if proxy_on {
                                                                crate::i18n::t1("运行中 · {0} 活动连接", &(active_conns))
                                                            } else {
                                                                crate::i18n::t("已停止 · 点击开关启动").into()
                                                            }),
                                                    ),
                                            ),
                                    )
                                    .child(toggle_switch("pop-master-switch", proxy_on, {
                                        let ae = app_ent.clone();
                                        move |_, _, cx| {
                                            ae.update(cx, |a, cx| {
                                                a.toggle_proxy();
                                                cx.notify();
                                            });
                                        }
                                    })),
                            )
                            // 2. Optional Live Waveform Card
                            .children(show_chart.then(|| {
                                div()
                                    .p_2p5()
                                    .rounded_xl()
                                    .bg(theme::bg_group())
                                    .border_1()
                                    .border_color(theme::border_hairline())
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .font_family(mono_font())
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme::sys_blue())
                                                    .child(format!("↓ {}", down_rate)),
                                            )
                                            .children(exit_ip.clone().map(|ip| {
                                                pill_badge(
                                                    crate::i18n::t1("出口 {0}", &(ip)),
                                                    theme::sys_teal(),
                                                    theme::tint_teal(),
                                                )
                                            }))
                                            .child(
                                                div()
                                                    .font_family(mono_font())
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme::sys_green())
                                                    .child(format!("↑ {}", up_rate)),
                                            ),
                                    )
                                    .child(throughput_chart(samples, 50.0))
                            }))
                            // 2b. Quick Profile Switcher Pills (when >1 profile exists)
                            .children((profiles.len() > 1).then(|| {
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap_1()
                                    .children(profiles.into_iter().map(|p| {
                                        let is_act = p.id == active_profile_id;
                                        let pid = p.id.clone();
                                        let ae = app_ent.clone();
                                        div()
                                            .id(SharedString::from(format!("pop-prof-{}", p.id)))
                                            .px_2()
                                            .py_0p5()
                                            .rounded_full()
                                            .bg(if is_act { theme::sys_blue() } else { theme::bg_pill() })
                                            .text_xs()
                                            .text_color(if is_act { theme::text_on_accent() } else { theme::text_secondary() })
                                            .cursor_pointer()
                                            .on_click(move |_, _, cx| {
                                                ae.update(cx, |a, cx| {
                                                    a.switch_profile(&pid, cx);
                                                    cx.notify();
                                                });
                                            })
                                            .child(p.name)
                                    }))
                            }))
                            // 3. Customizable 2×2 Control Center Bento Grid
                            .child(div().flex().flex_col().gap_2().children(tile_rows))
                            // 4. Outbound Mode Segmented Bar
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
                                    .child(pop_mode_btn("pm-direct", crate::i18n::t("直接连接"), ProxyMode::Direct, mode, app_ent.clone()))
                                    .child(pop_mode_btn("pm-rule", crate::i18n::t("规则模式"), ProxyMode::Rule, mode, app_ent.clone()))
                                    .child(pop_mode_btn("pm-global", crate::i18n::t("全局代理"), ProxyMode::Global, mode, app_ent.clone())),
                            )
                            // 5. Optional Inline Policy Switcher (scrollable, all groups & up to 12 members)
                            .children(show_policy.then(|| {
                                div()
                                    .id("pop-policy-scroll")
                                    .max_h(px(148.0))
                                    .overflow_y_scroll()
                                    .p_2p5()
                                    .rounded_xl()
                                    .bg(theme::bg_group())
                                    .border_1()
                                    .border_color(theme::border_hairline())
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .children(groups.into_iter().map(|grp| {
                                        let gid = grp.id.clone();
                                        let sel = grp.selected.clone();
                                        let resolved_members = grp.resolve_members(&all_nodes);
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme::text_secondary())
                                                    .child(grp.tag),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .flex_wrap()
                                                    .gap_1()
                                                    .children(resolved_members.into_iter().take(12).map(|m| {
                                                        let is_active = m == sel;
                                                        let lat = latency_map.get(&m).copied().flatten();
                                                        let gid_c = gid.clone();
                                                        let m_c = m.clone();
                                                        let ae = app_ent.clone();
                                                        let display = match lat {
                                                            Some(ms) => format!("{} {}ms", m, ms),
                                                            None => m.clone(),
                                                        };
                                                        div()
                                                            .id(SharedString::from(format!("pop-m-{}-{}", gid, m)))
                                                            .px_2()
                                                            .py_1()
                                                            .rounded_md()
                                                            .bg(if is_active {
                                                                theme::sys_blue()
                                                            } else {
                                                                theme::bg_pill()
                                                            })
                                                            .text_xs()
                                                            .text_color(if is_active {
                                                                theme::text_on_accent()
                                                            } else {
                                                                theme::text_primary()
                                                            })
                                                            .cursor_pointer()
                                                            .on_click(move |_, _, cx| {
                                                                ae.update(cx, |a, cx| {
                                                                    a.select_group_member(&gid_c, &m_c);
                                                                    cx.notify();
                                                                });
                                                            })
                                                            .child(display)
                                                    })),
                                            )
                                    }))
                            })),
                    )
                    // 6. Footer Utility Bar (with 1-click 「外观定制」!)
                    .child(
                        div()
                            .pt_2()
                            .border_t_1()
                            .border_color(theme::border_hairline())
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(pop_footer_btn("pf-main", crate::i18n::t("主窗口"), app_ent.clone(), Some(ActiveTab::Overview)))
                            .child(pop_footer_btn("pf-cap", crate::i18n::t("抓包"), app_ent.clone(), Some(ActiveTab::Capture)))
                            .child(pop_footer_btn("pf-tk", crate::i18n::t("工具箱"), app_ent.clone(), Some(ActiveTab::Toolkit)))
                            .child(pop_footer_btn("pf-style", crate::i18n::t("外观"), app_ent.clone(), Some(ActiveTab::Appearance)))
                            .child(
                                div()
                                    .id("pf-quit")
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .hover(|s| s.bg(theme::bg_danger_hover()))
                                    .text_xs()
                                    .text_color(theme::sys_red())
                                    .cursor_pointer()
                                    .on_click(|_, _, cx| cx.quit())
                                    .child(crate::i18n::t("退出")),
                            ),
                    ),
            )
    }
}

fn pop_mode_btn(
    id: &'static str,
    label: &'static str,
    target: ProxyMode,
    current: ProxyMode,
    ae: Entity<NetPrismApp>,
) -> impl IntoElement {
    let active = target == current;
    div()
        .id(id)
        .flex_1()
        .h(px(26.0))
        .rounded_md()
        .bg(if active {
            theme::bg_segmented_active()
        } else {
            theme::bg_segmented_track()
        })
        .flex()
        .items_center()
        .justify_center()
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
        .on_click(move |_, _, cx| {
            ae.update(cx, |a, cx| {
                a.set_mode(target);
                cx.notify();
            });
        })
        .child(label)
}

fn pop_footer_btn(
    id: &'static str,
    label: &'static str,
    ae: Entity<NetPrismApp>,
    tab: Option<ActiveTab>,
) -> impl IntoElement {
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded_md()
        .hover(|s| s.bg(theme::bg_row_hover()))
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme::text_primary())
        .cursor_pointer()
        .on_click(move |_, window, cx| {
            TrayPopoverView::open_main_and_focus(ae.clone(), tab, window, cx);
        })
        .child(label)
}
