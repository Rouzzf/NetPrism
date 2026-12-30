use crate::components::{
    button_primary, button_subtle, inset_group, mono_font, pill_badge, setting_row, toggle_switch,
};
use crate::icons::{IconKind, icon};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ObjectFit, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, StyledImage, div, img, px, rgb,
};
use netprism_core::{AccentColor, ThemePreset, UiFontStyle};

pub fn sidebar_item_label(key: &str) -> (&'static str, IconKind) {
    match key {
        "overview" => ("概览", IconKind::Overview),
        "activity" => ("活动连接", IconKind::Activity),
        "nodes" => ("策略与节点", IconKind::Policy),
        "apps" => ("应用与游戏", IconKind::Apps),
        "rules" => ("规则与测试", IconKind::Rules),
        "modules" => ("模块", IconKind::Modules),
        "capture" => ("全流量抓包", IconKind::Capture),
        "toolkit" => ("网络工具箱", IconKind::Toolkit),
        "logs" => ("运行日志", IconKind::Logs),
        "dns" => ("DNS 与系统", IconKind::Dns),
        "appearance" => ("个性外观", IconKind::Palette),
        _ => ("功能", IconKind::Sparkles),
    }
}

pub fn tray_tile_label(key: &str) -> &'static str {
    match key {
        "sys_proxy" => "系统代理",
        "tun" => "增强模式 (TUN)",
        "mitm" => "MITM 抓包",
        "rewrite" => "Rewrite 改写",
        "fake_ip" => "Fake-IP 加速",
        "ssh_guard" => "SSH 防死锁",
        "chaos" => "弱网模拟",
        "allow_lan" => "局域网共享",
        _ => "快捷开关",
    }
}

fn theme_swatch_colors(preset: ThemePreset) -> (u32, u32, u32, u32) {
    // (bg, card, accent1, accent2)
    match preset {
        ThemePreset::SurgeCarbon => (0x1c1c1e, 0x2c2c30, 0x0a84ff, 0x30d158),
        ThemePreset::SurgeLight => (0xf5f5f7, 0xffffff, 0x007aff, 0x28cd41),
        ThemePreset::ComicPop => (0xfff5e4, 0xfffdf8, 0x2563eb, 0xff6b35),
        ThemePreset::SakuraAnime => (0xfff0f5, 0xffffff, 0xec4899, 0xa855f7),
        ThemePreset::CyberMatrix => (0x0b0d17, 0x161b30, 0x00e5ff, 0xff2e93),
    }
}

pub fn render_appearance(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let cur_preset = app.config.ui.theme_preset;
    let cur_wp = app.config.ui.wallpaper_preset.clone();
    let cur_font = app.config.ui.font_style;
    let wp_opacity = app.config.ui.wallpaper_opacity;
    let glass_opacity = app.config.ui.card_glass_opacity;
    let sidebar_items = app.config.ui.sidebar_items.clone();
    let total_items = sidebar_items.len();
    let tray_tiles = app.config.ui.tray_tiles.clone();

    div()
        .flex()
        .flex_col()
        .gap_4()
        // 1. 5 Visual Theme Gallery (incl. Comic Pop & Sakura Anime & Cyber Matrix!)
        .child(inset_group(
            "主题风格画廊 (Theme Studio)",
            Some("点击立即全局切换（含主窗口与菜单栏托盘 Popover）".into()),
            div()
                .p_3p5()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_3()
                .children(ThemePreset::all().into_iter().map(|preset| {
                    let active = preset == cur_preset;
                    let (bg_h, card_h, a1_h, a2_h) = theme_swatch_colors(preset);
                    div()
                        .id(SharedString::from(format!("tp-{:?}", preset)))
                        .w(px(184.0))
                        .p_2p5()
                        .rounded_xl()
                        .bg(if active {
                            theme::tint_blue()
                        } else {
                            theme::bg_input()
                        })
                        .border_2()
                        .border_color(if active {
                            theme::sys_blue()
                        } else if preset.is_comic() {
                            rgb(0x1b192e)
                        } else {
                            theme::border_hairline()
                        })
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::bg_row_hover()))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_theme_preset(preset);
                            cx.notify();
                        }))
                        // Mini live palette preview block
                        .child(
                            div()
                                .h(px(58.0))
                                .rounded_lg()
                                .bg(rgb(bg_h))
                                .border_1()
                                .border_color(if preset.is_comic() {
                                    rgb(0x1b192e)
                                } else {
                                    theme::border_subtle()
                                })
                                .p_2()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_1p5()
                                .child(
                                    div()
                                        .w(px(34.0))
                                        .h_full()
                                        .rounded_md()
                                        .bg(rgb(card_h))
                                        .p_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(div().h(px(6.0)).rounded_full().bg(rgb(a1_h)))
                                        .child(div().h(px(4.0)).w(px(18.0)).rounded_full().bg(rgb(a2_h))),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .h_full()
                                        .rounded_md()
                                        .bg(rgb(card_h))
                                        .p_1p5()
                                        .flex()
                                        .flex_col()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap_1()
                                                .child(div().w(px(10.0)).h(px(10.0)).rounded_full().bg(rgb(a1_h)))
                                                .child(div().w(px(10.0)).h(px(10.0)).rounded_full().bg(rgb(a2_h))),
                                        )
                                        .child(div().h(px(5.0)).rounded_full().bg(rgb(a1_h))),
                                ),
                        )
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
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text_primary())
                                                .child(preset.label()),
                                        )
                                        .children(active.then(|| {
                                            pill_badge("当前", rgb(0xffffff), theme::sys_blue())
                                        })),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(preset.subtitle()),
                                ),
                        )
                })),
        ))
        // 1b. Accent Color Studio (independent of base theme!)
        .child(inset_group(
            "强调色工作室 (Accent Color)",
            Some("自由组合任意主题与高亮主色，即时同步按钮、导航、波形图与策略选中态".into()),
            div()
                .p_3p5()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .children(AccentColor::all().into_iter().map(|acc| {
                    let active = app.config.ui.accent_color == acc;
                    div()
                        .id(SharedString::from(format!("acc-{:?}", acc)))
                        .px_3()
                        .py_1p5()
                        .rounded_full()
                        .bg(if active { theme::tint_blue() } else { theme::bg_input() })
                        .border_1()
                        .border_color(if active {
                            theme::sys_blue()
                        } else {
                            theme::border_hairline()
                        })
                        .hover(|s| s.bg(theme::bg_row_hover()))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_accent_color(acc);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(14.0))
                                .h(px(14.0))
                                .rounded_full()
                                .bg(rgb(acc.swatch_hex()))
                                .border_1()
                                .border_color(theme::border_hairline()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_weight(if active {
                                    FontWeight::SEMIBOLD
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(theme::text_primary())
                                .child(acc.label()),
                        )
                })),
        ))
        // 2. Background Wallpaper & Glass Controls
        .child(inset_group(
            "背景壁纸与毛玻璃通透度",
            Some("内置 3 套原创高清二次元 / 漫画 / 赛博壁纸，也支持任意本地图片".into()),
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
                        .gap_3()
                        .child(wp_card(
                            "wp-none",
                            "纯净纯色",
                            None,
                            cur_wp == "none",
                            cx.listener(|this, _, _, cx| {
                                this.set_wallpaper_preset("none");
                                cx.notify();
                            }),
                        ))
                        .child(wp_card(
                            "wp-comic",
                            "漫画波普",
                            app.resolve_wallpaper_file("comic-pop"),
                            cur_wp == "comic-pop",
                            cx.listener(|this, _, _, cx| {
                                this.set_wallpaper_preset("comic-pop");
                                cx.notify();
                            }),
                        ))
                        .child(wp_card(
                            "wp-sakura",
                            "樱花物语",
                            app.resolve_wallpaper_file("sakura-anime"),
                            cur_wp == "sakura-anime",
                            cx.listener(|this, _, _, cx| {
                                this.set_wallpaper_preset("sakura-anime");
                                cx.notify();
                            }),
                        ))
                        .child(wp_card(
                            "wp-cyber",
                            "赛博霓虹",
                            app.resolve_wallpaper_file("cyber-neon"),
                            cur_wp == "cyber-neon",
                            cx.listener(|this, _, _, cx| {
                                this.set_wallpaper_preset("cyber-neon");
                                cx.notify();
                            }),
                        ))
                        .child(
                            div()
                                .id("wp-pick-custom")
                                .w(px(144.0))
                                .h(px(88.0))
                                .rounded_xl()
                                .bg(if cur_wp == "custom" {
                                    theme::tint_blue()
                                } else {
                                    theme::bg_input()
                                })
                                .border_1()
                                .border_color(if cur_wp == "custom" {
                                    theme::sys_blue()
                                } else {
                                    theme::border_hairline()
                                })
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap_1p5()
                                .cursor_pointer()
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.pick_custom_wallpaper();
                                    cx.notify();
                                }))
                                .child(icon(IconKind::Image, 20.0, theme::sys_blue()))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(if cur_wp == "custom" {
                                            "更换本地图片"
                                        } else {
                                            "选择本地图片..."
                                        }),
                                ),
                        ),
                )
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
                                .gap_1p5()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_secondary())
                                        .child("壁纸显影:"),
                                )
                                .children([0.18f32, 0.35, 0.50, 0.68, 0.85].into_iter().map(|v| {
                                    let active = (wp_opacity - v).abs() < 0.06;
                                    let lbl = format!("{}%", (v * 100.0).round() as u32);
                                    let id = SharedString::from(format!("wpo-{}", (v * 100.0) as u32));
                                    if active {
                                        button_primary(id, lbl, cx.listener(move |this, _, _, cx| {
                                            this.set_wallpaper_opacity(v);
                                            cx.notify();
                                        }))
                                        .into_any_element()
                                    } else {
                                        button_subtle(id, lbl, cx.listener(move |this, _, _, cx| {
                                            this.set_wallpaper_opacity(v);
                                            cx.notify();
                                        }))
                                        .into_any_element()
                                    }
                                })),
                        )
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
                                        .child("卡片磨砂:"),
                                )
                                .children(
                                    [(0.66f32, "高透"), (0.80, "磨砂"), (0.90, "稳重"), (1.0, "实底")]
                                        .into_iter()
                                        .map(|(v, lbl)| {
                                            let active = (glass_opacity - v).abs() < 0.05;
                                            let id = SharedString::from(format!(
                                                "cgo-{}",
                                                (v * 100.0) as u32
                                            ));
                                            if active {
                                                button_primary(
                                                    id,
                                                    lbl,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.set_card_glass_opacity(v);
                                                        cx.notify();
                                                    }),
                                                )
                                                .into_any_element()
                                            } else {
                                                button_subtle(
                                                    id,
                                                    lbl,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.set_card_glass_opacity(v);
                                                        cx.notify();
                                                    }),
                                                )
                                                .into_any_element()
                                            }
                                        }),
                                ),
                        ),
                ),
        ))
        // 3. Typography & Sidebar Mode
        .child(inset_group(
            "字体风格与侧边栏形态",
            Some("一键切换圆润卡通字体 / 优雅系统字体 / 极客等宽字体".into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    "界面字体",
                    Some(format!("当前渲染字体: {}", theme::ui_font()).into()),
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .children(UiFontStyle::all().into_iter().map(|fs| {
                            let active = fs == cur_font;
                            let id = SharedString::from(format!("font-{:?}", fs));
                            if active {
                                button_primary(
                                    id,
                                    fs.label(),
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_font_style(fs);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            } else {
                                button_subtle(
                                    id,
                                    fs.label(),
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_font_style(fs);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            }
                        })),
                    true,
                ))
                .child(setting_row(
                    "精简图标侧边栏 (Icon Rail)",
                    Some("收起后仅保留清爽图标栏，给 Wireshark 抓包与工具箱腾出更大画布".into()),
                    toggle_switch(
                        "sw-sidebar-collapsed",
                        app.config.ui.sidebar_collapsed,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_sidebar_collapsed();
                            cx.notify();
                        }),
                    ),
                    false,
                )),
        ))
        // 4. Custom Sidebar Menu Order & Visibility
        .child(inset_group(
            "自定义侧边栏菜单（显示 / 隐藏 / 排序）",
            Some("打造你自己的工作流顺序，「概览」与「个性外观」固定保留防误藏".into()),
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px_3p5()
                        .py_2()
                        .border_b_1()
                        .border_color(theme::border_subtle())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child("使用 ↑ / ↓ 自由调整顺序，开关控制是否显示在左侧菜单"),
                        )
                        .child(button_subtle(
                            "btn-reset-sidebar",
                            "恢复默认菜单",
                            cx.listener(|this, _, _, cx| {
                                this.reset_sidebar_menu();
                                cx.notify();
                            }),
                        )),
                )
                .children(sidebar_items.into_iter().enumerate().map(|(idx, item)| {
                    let key_t = item.key.clone();
                    let key_u = item.key.clone();
                    let key_d = item.key.clone();
                    let (label, ico) = sidebar_item_label(&item.key);
                    let locked = item.key == "overview" || item.key == "appearance";

                    div()
                        .px_3p5()
                        .py_2()
                        .border_t_1()
                        .border_color(if idx == 0 {
                            theme::bg_group()
                        } else {
                            theme::border_subtle()
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2p5()
                                .child(icon(ico, 15.0, theme::sys_blue()))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::text_primary())
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(format!("#{}", idx + 1)),
                                )
                                .children(locked.then(|| {
                                    pill_badge("固定", theme::text_tertiary(), theme::bg_pill())
                                })),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(button_subtle(
                                    SharedString::from(format!("mv-up-{}", item.key)),
                                    "↑",
                                    cx.listener(move |this, _, _, cx| {
                                        if idx > 0 {
                                            this.move_sidebar_item(&key_u, -1);
                                            cx.notify();
                                        }
                                    }),
                                ))
                                .child(button_subtle(
                                    SharedString::from(format!("mv-dn-{}", item.key)),
                                    "↓",
                                    cx.listener(move |this, _, _, cx| {
                                        if idx + 1 < total_items {
                                            this.move_sidebar_item(&key_d, 1);
                                            cx.notify();
                                        }
                                    }),
                                ))
                                .child(toggle_switch(
                                    SharedString::from(format!("vis-{}", item.key)),
                                    item.visible || locked,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_sidebar_item(&key_t);
                                        cx.notify();
                                    }),
                                )),
                        )
                })),
        ))
        // 5. Custom Menu Bar Control Center Popover
        .child(inset_group(
            "自定义菜单栏托盘 Popover",
            Some(format!("已选 {}/4 个控制中心磁贴（点击图标即时弹出）", tray_tiles.len()).into()),
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .p_3p5()
                        .border_b_1()
                        .border_color(theme::border_subtle())
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .children(
                            [
                                "sys_proxy",
                                "tun",
                                "mitm",
                                "rewrite",
                                "fake_ip",
                                "ssh_guard",
                                "chaos",
                                "allow_lan",
                            ]
                            .into_iter()
                            .map(|tk| {
                                let selected = tray_tiles.iter().any(|k| k == tk);
                                let id = SharedString::from(format!("tray-t-{}", tk));
                                if selected {
                                    button_primary(
                                        id,
                                        format!("✓ {}", tray_tile_label(tk)),
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_tray_tile(tk);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                } else {
                                    button_subtle(
                                        id,
                                        tray_tile_label(tk),
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_tray_tile(tk);
                                            cx.notify();
                                        }),
                                    )
                                    .into_any_element()
                                }
                            }),
                        ),
                )
                .child(setting_row(
                    "托盘显示实时速率波形图",
                    None,
                    toggle_switch(
                        "sw-tray-chart",
                        app.config.ui.tray_show_chart,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_tray_show_chart();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    "托盘显示策略组快捷切换",
                    None,
                    toggle_switch(
                        "sw-tray-policy",
                        app.config.ui.tray_show_policy,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_tray_show_policy();
                            cx.notify();
                        }),
                    ),
                    false,
                )),
        ))
}

fn wp_card(
    id: &'static str,
    label: &'static str,
    preview_path: Option<std::path::PathBuf>,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(144.0))
        .h(px(88.0))
        .rounded_xl()
        .relative()
        .overflow_hidden()
        .bg(theme::bg_input())
        .border_2()
        .border_color(if active {
            theme::sys_blue()
        } else {
            theme::border_hairline()
        })
        .cursor_pointer()
        .on_click(on_click)
        .child(match preview_path {
            Some(p) => img(p)
                .object_fit(ObjectFit::Cover)
                .size_full()
                .into_any_element(),
            None => div()
                .size_full()
                .bg(theme::bg_window())
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(theme::text_tertiary())
                .child("无壁纸")
                .into_any_element(),
        })
        .child(
            div()
                .absolute()
                .left_0()
                .right_0()
                .bottom_0()
                .px_2()
                .py_1()
                .bg(gpui::rgba(0x00000088))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(0xffffff))
                        .child(label),
                )
                .children(active.then(|| {
                    div()
                        .w(px(8.0))
                        .h(px(8.0))
                        .rounded_full()
                        .bg(theme::sys_green())
                })),
        )
}
