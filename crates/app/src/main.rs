mod charts;
mod clash_api;
mod components;
mod i18n;
mod icons;
mod menubar;
mod popover;
mod state;
mod theme;
mod views;

use components::{
    button_danger_ghost, button_primary, button_subtle, mono_font, outbound_selector_pill,
};
use gpui::{
    App, Bounds, Context, Entity, Focusable, FontWeight, Global, InteractiveElement, IntoElement,
    KeyBinding, KeyDownEvent, Menu, MenuItem, MouseMoveEvent, OsAction, ParentElement, Render,
    SharedString, StatefulInteractiveElement, Styled, Window, WindowBounds, WindowOptions, actions,
    div, hsla, point, prelude::*, px, rgb, size,
};
use gpui_platform::application;
use icons::{IconKind, icon};
use netprism_core::{ProxyProtocol, RuleKind};
use state::{
    ActiveModal, ActiveTab, ContextMenuState, ContextMenuTarget, NetPrismApp, PickerTarget,
    ToolkitSubTab,
};

actions!(
    netprism,
    [
        QuitApp,
        CloseWindow,
        HideApp,
        HideOthers,
        MinimizeWindow,
        OpenMainWindow,
        OpenSettings,
        ToggleProxyAction,
        TestLatencyAction,
        ToggleMitmAction,
    ]
);
use components::{EditCopy, EditCut, EditPaste, EditRedo, EditSelectAll, EditUndo};

pub fn build_app_menus() -> Vec<Menu> {
    vec![
        Menu {
            name: "NetPrism".into(),
            items: vec![
                MenuItem::action(i18n::t("偏好设置..."), OpenSettings),
                MenuItem::separator(),
                MenuItem::action(i18n::t("隐藏 NetPrism"), HideApp),
                MenuItem::action(i18n::t("隐藏其他"), HideOthers),
                MenuItem::separator(),
                MenuItem::action(i18n::t("退出 NetPrism"), QuitApp),
            ],
            disabled: false,
        },
        Menu {
            name: i18n::t("文件").into(),
            items: vec![
                MenuItem::action(i18n::t("打开 NetPrism 主界面"), OpenMainWindow),
                MenuItem::separator(),
                MenuItem::action(i18n::t("关闭窗口"), CloseWindow),
            ],
            disabled: false,
        },
        Menu {
            name: i18n::t("编辑").into(),
            items: vec![
                MenuItem::os_action(i18n::t("撤销"), EditUndo, OsAction::Undo),
                MenuItem::os_action(i18n::t("重做"), EditRedo, OsAction::Redo),
                MenuItem::separator(),
                MenuItem::os_action(i18n::t("剪切"), EditCut, OsAction::Cut),
                MenuItem::os_action(i18n::t("复制"), EditCopy, OsAction::Copy),
                MenuItem::os_action(i18n::t("粘贴"), EditPaste, OsAction::Paste),
                MenuItem::os_action(i18n::t("全选"), EditSelectAll, OsAction::SelectAll),
            ],
            disabled: false,
        },
        Menu {
            name: i18n::t("代理").into(),
            items: vec![
                MenuItem::action(i18n::t("切换代理总开关"), ToggleProxyAction),
                MenuItem::action(i18n::t("一键测速"), TestLatencyAction),
                MenuItem::action(i18n::t("切换 MITM 抓包"), ToggleMitmAction),
            ],
            disabled: false,
        },
        Menu {
            name: i18n::t("窗口").into(),
            items: vec![MenuItem::action(i18n::t("最小化"), MinimizeWindow)],
            disabled: false,
        },
    ]
}

pub struct SharedAppState(pub Entity<NetPrismApp>);
impl Global for SharedAppState {}

pub fn open_main_window(cx: &mut App, entity: Entity<NetPrismApp>) {
    let bounds = Bounds::centered(None, size(px(1340.0), px(860.0)), cx);
    let opening = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(gpui::TitlebarOptions {
                title: None,
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.0), px(14.0))),
            }),
            window_background: gpui::WindowBackgroundAppearance::Blurred,
            ..Default::default()
        },
        move |_, _| entity.clone(),
    );

    cx.activate(true);

    cx.spawn(async move |cx| match opening.await {
        Ok(_window) => {
            cx.update(|cx| cx.activate(true));
        }
        Err(err) => {
            tracing::error!("Failed to open NetPrism window: {}", err);
        }
    })
    .detach();
}

impl Render for NetPrismApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active = self.active_tab;
        let proxy_on = self.config.proxy_enabled;
        let mode = self.config.mode;
        let capture_count = self
            .packet_store
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
            .max(self.capture_store.read().map(|s| s.len()).unwrap_or(0));
        let bp_count = self.pending_breakpoints.len();
        let active_conns = self.active_connections.len();
        let profile_name = self.profile_store.active_name().to_string();
        let page_title = match active {
            ActiveTab::Overview => i18n::t("概览"),
            ActiveTab::ExitLab => i18n::t("出口与测速"),
            ActiveTab::Activity => i18n::t("活动连接"),
            ActiveTab::Nodes => i18n::t("策略与节点"),
            ActiveTab::Apps => i18n::t("应用与游戏"),
            ActiveTab::Rules => i18n::t("规则与测试"),
            ActiveTab::Modules => i18n::t("模块"),
            ActiveTab::Capture => i18n::t("全流量抓包"),
            ActiveTab::Toolkit => i18n::t("网络工具箱"),
            ActiveTab::Logs => i18n::t("运行日志"),
            ActiveTab::DnsSettings => i18n::t("DNS 与系统"),
            ActiveTab::Appearance => i18n::t("个性外观与菜单"),
        };
        let collapsed = self.config.ui.sidebar_collapsed;
        let wp_path = self.active_wallpaper_path();
        let sidebar_items = self.config.ui.sidebar_items.clone();
        let nodes_count = self.config.nodes.len();
        let apps_count = self.config.app_rules.len();
        let rules_count = self.config.route_rules.len();
        let mods_count = self.config.modules.iter().filter(|m| m.enabled).count();
        let log_count = self.log_hub.len();
        let mut nav_els = Vec::new();
        for it in sidebar_items
            .into_iter()
            .filter(|it| it.visible || it.key == "overview" || it.key == "appearance")
        {
            let tab = match it.key.as_str() {
                "overview" => ActiveTab::Overview,
                "exit_lab" => ActiveTab::ExitLab,
                "activity" => ActiveTab::Activity,
                "nodes" => ActiveTab::Nodes,
                "apps" => ActiveTab::Apps,
                "rules" => ActiveTab::Rules,
                "modules" => ActiveTab::Modules,
                "capture" => ActiveTab::Capture,
                "toolkit" => ActiveTab::Toolkit,
                "logs" => ActiveTab::Logs,
                "dns" => ActiveTab::DnsSettings,
                _ => ActiveTab::Appearance,
            };
            let (label, ico) = views::appearance::sidebar_item_label(&it.key);
            let (badge, alert) = match tab {
                ActiveTab::Activity => (Some(format!("{}", active_conns)), false),
                ActiveTab::Nodes => (Some(format!("{}", nodes_count)), false),
                ActiveTab::Apps => (Some(format!("{}", apps_count)), false),
                ActiveTab::Rules => (Some(format!("{}", rules_count)), false),
                ActiveTab::Modules => (Some(format!("{}", mods_count)), false),
                ActiveTab::Capture => (
                    Some(if bp_count > 0 {
                        crate::i18n::t1("{0} 断点", &(bp_count))
                    } else {
                        format!("{}", capture_count)
                    }),
                    bp_count > 0,
                ),
                ActiveTab::Logs => (Some(format!("{}", log_count)), false),
                _ => (None, false),
            };
            nav_els.push(nav_item_custom(
                SharedString::from(format!("nav-{}", it.key)),
                ico,
                label,
                badge,
                alert,
                collapsed,
                tab,
                active,
                cx,
            ));
        }

        let root_has_overlay = self.active_picker.is_some()
            || self.active_modal.is_some()
            || self.show_profile_menu
            || self.context_menu.is_some()
            || self.show_command_palette;

        let light_mode = theme::is_light_theme();

        div()
            .id("netprism-root")
            .relative()
            .size_full()
            .font_family(theme::ui_font())
            .flex()
            .flex_row()
            .bg(theme::bg_window())
            .text_color(theme::text_primary())
            .on_drop(cx.listener(|this, paths: &gpui::ExternalPaths, _, cx| {
                this.handle_dropped_files(paths.paths());
                cx.notify();
            }))
            // Optional full-bleed custom / anime / comic wallpaper backdrop + readable scrim
            .children(wp_path.into_iter().map(|p| {
                div()
                    .absolute()
                    .inset_0()
                    .overflow_hidden()
                    .child(gpui::img(p).object_fit(gpui::ObjectFit::Cover).size_full())
                    .child(div().absolute().inset_0().bg(theme::wallpaper_scrim()))
            }))
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                if this.dragging_capture_split {
                    let side_w = if this.config.ui.sidebar_collapsed {
                        66.0
                    } else {
                        222.0
                    };
                    let win_w = f32::from(window.bounds().size.width);
                    let content_w = (win_w - side_w - 40.0).max(400.0);
                    let rel_x = f32::from(ev.position.x) - side_w - 20.0;
                    this.capture_split_ratio = (rel_x / content_w).clamp(0.30, 0.75);
                    cx.notify();
                }
            }))
            .on_mouse_up(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.dragging_capture_split {
                        this.dragging_capture_split = false;
                        cx.notify();
                    }
                }),
            )
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                let key = ev.keystroke.key.as_str();
                let cmd = ev.keystroke.modifiers.platform || ev.keystroke.modifiers.control;
                if key == "escape" {
                    this.close_topmost_overlay();
                    cx.stop_propagation();
                    cx.notify();
                } else if key == "down" && this.show_command_palette {
                    let q = this
                        .cmd_palette_input
                        .read(cx)
                        .value()
                        .trim()
                        .to_ascii_lowercase();
                    let len = build_command_palette_items(this, &q).len();
                    if len > 0 {
                        this.cmd_palette_selected = (this.cmd_palette_selected + 1) % len;
                    }
                    cx.notify();
                } else if key == "up" && this.show_command_palette {
                    let q = this
                        .cmd_palette_input
                        .read(cx)
                        .value()
                        .trim()
                        .to_ascii_lowercase();
                    let len = build_command_palette_items(this, &q).len();
                    if len > 0 {
                        this.cmd_palette_selected =
                            (this.cmd_palette_selected + len - 1) % len;
                    }
                    cx.notify();
                } else if key == "enter" && this.show_command_palette {
                    let q = this
                        .cmd_palette_input
                        .read(cx)
                        .value()
                        .trim()
                        .to_ascii_lowercase();
                    let items = build_command_palette_items(this, &q);
                    let idx = this.cmd_palette_selected.min(items.len().saturating_sub(1));
                    if let Some(entry) = items.get(idx) {
                        execute_command_palette_item(this, entry.action.clone(), cx);
                    }
                    cx.notify();
                } else if cmd && key == "k" {
                    this.toggle_command_palette(window, cx);
                    cx.stop_propagation();
                    cx.notify();
                } else if cmd && key == "\\" {
                    this.toggle_sidebar_collapsed();
                    cx.stop_propagation();
                    cx.notify();
                } else if !cmd
                    && !this.show_command_palette
                    && this.active_modal.is_none()
                    && this.active_tab == ActiveTab::Capture
                    && !this.capture_filter_input.read(cx).focus_handle(cx).is_focused(window)
                    && !this.capture_body_search_input.read(cx).focus_handle(cx).is_focused(window)
                    && !this.wireshark_filter_input.read(cx).focus_handle(cx).is_focused(window)
                    && key == "down"
                {
                    this.step_capture_selection(1);
                    cx.notify();
                } else if !cmd
                    && !this.show_command_palette
                    && this.active_modal.is_none()
                    && this.active_tab == ActiveTab::Capture
                    && !this.capture_filter_input.read(cx).focus_handle(cx).is_focused(window)
                    && !this.capture_body_search_input.read(cx).focus_handle(cx).is_focused(window)
                    && !this.wireshark_filter_input.read(cx).focus_handle(cx).is_focused(window)
                    && key == "up"
                {
                    this.step_capture_selection(-1);
                    cx.notify();
                } else if cmd && matches!(key, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9") {
                    this.active_tab = match key {
                        "1" => ActiveTab::Overview,
                        "2" => ActiveTab::Activity,
                        "3" => ActiveTab::Nodes,
                        "4" => ActiveTab::Apps,
                        "5" => ActiveTab::Rules,
                        "6" => ActiveTab::Modules,
                        "7" => ActiveTab::Capture,
                        "8" => ActiveTab::Toolkit,
                        _ => ActiveTab::Logs,
                    };
                    if this.active_tab == ActiveTab::Toolkit
                        && this.listening_ports.is_empty()
                        && !this.radar_loading
                    {
                        this.refresh_network_radar();
                    }
                    cx.notify();
                } else if cmd && key == "f" {
                    let fh_opt = match this.active_tab {
                        ActiveTab::Nodes => Some(this.node_search_input.read(cx).focus_handle(cx)),
                        ActiveTab::Logs => Some(this.log_search_input.read(cx).focus_handle(cx)),
                        ActiveTab::Apps => Some(this.app_search_input.read(cx).focus_handle(cx)),
                        ActiveTab::Rules => Some(this.rule_search_input.read(cx).focus_handle(cx)),
                        ActiveTab::Activity => Some(this.activity_filter_input.read(cx).focus_handle(cx)),
                        ActiveTab::Capture => Some(if this.capture_sub_tab == state::CaptureSubTab::Packets {
                            this.wireshark_filter_input.read(cx).focus_handle(cx)
                        } else {
                            this.capture_filter_input.read(cx).focus_handle(cx)
                        }),
                        _ => None,
                    };
                    if let Some(fh) = fh_opt {
                        window.focus(&fh, cx);
                    } else {
                        this.toggle_command_palette(window, cx);
                    }
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            // Left customizable sidebar (supports custom order, hide/show & compact Icon Rail)
            .child(
                div()
                    .w(px(if collapsed { 66.0 } else { 222.0 }))
                    .h_full()
                    .bg(theme::bg_sidebar())
                    .border_r_1()
                    .border_color(theme::border_hairline())
                    .pt(px(if cfg!(target_os = "macos") { 38.0 } else { 12.0 }))
                    .px(px(if collapsed { 8.0 } else { 12.0 }))
                    .pb_3()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            // Profile Switcher + Collapse Toggle
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .child(if collapsed {
                                        div()
                                            .id("btn-sidebar-unfold")
                                            .flex_1()
                                            .h(px(36.0))
                                            .rounded_lg()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.toggle_sidebar_collapsed();
                                                cx.notify();
                                            }))
                                            .child(icon(IconKind::SidebarToggle, 16.0, theme::text_primary()))
                                            .into_any_element()
                                    } else {
                                        div()
                                            .id("btn-profile-switcher")
                                            .flex_1()
                                            .px_2p5()
                                            .py_2()
                                            .rounded_lg()
                                            .bg(theme::bg_group())
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .border_1()
                                            .border_color(if self.show_profile_menu {
                                                theme::border_focus()
                                            } else {
                                                theme::border_hairline()
                                            })
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.active_picker = None;
                                                this.context_menu = None;
                                                this.show_profile_menu = !this.show_profile_menu;
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .w(px(24.0))
                                                            .h(px(24.0))
                                                            .rounded_full()
                                                            .bg(if proxy_on {
                                                                theme::sys_green()
                                                            } else {
                                                                theme::sys_blue()
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .child(icon(IconKind::Shield, 13.0, rgb(0xffffff))),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .flex_col()
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::SEMIBOLD)
                                                                    .text_color(theme::text_primary())
                                                                    .child("NetPrism"),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .truncate()
                                                                    .text_color(theme::text_tertiary())
                                                                    .child(profile_name),
                                                            ),
                                                    ),
                                            )
                                            .child(icon(
                                                IconKind::ChevronDown,
                                                12.0,
                                                theme::text_tertiary(),
                                            ))
                                            .into_any_element()
                                    }),
                            )
                            // User-customized ordered navigation menu
                            .child(
                                div()
                                    .id("sidebar-nav-scroll")
                                    .flex_1()
                                    .min_h_0()
                                    .overflow_y_scroll()
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .children(nav_els),
                            ),
                    )
                    // Surge 5 Bottom Live Speed & Master Power Dock
                    .child(if collapsed {
                        div()
                            .py_2()
                            .px_1()
                            .rounded_xl()
                            .bg(theme::bg_group())
                            .border_1()
                            .border_color(theme::border_hairline())
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(if proxy_on {
                                        theme::sys_green()
                                    } else {
                                        theme::text_tertiary()
                                    }),
                            )
                            .child(components::toggle_switch(
                                "sidebar-master-switch",
                                proxy_on,
                                cx.listener(|this, _, _, cx| {
                                    this.toggle_proxy();
                                    cx.notify();
                                }),
                            ))
                            .into_any_element()
                    } else {
                        div()
                            .p_2p5()
                            .rounded_xl()
                            .bg(theme::bg_group())
                            .border_1()
                            .border_color(theme::border_hairline())
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .flex_shrink_0()
                                                    .rounded_full()
                                                    .bg(if proxy_on {
                                                        theme::sys_green()
                                                    } else {
                                                        theme::text_tertiary()
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .truncate()
                                                    .whitespace_nowrap()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme::text_primary())
                                                    .child(if proxy_on { crate::i18n::t("代理运行中") } else { crate::i18n::t("已停止") }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .whitespace_nowrap()
                                            .font_family(mono_font())
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(format!(
                                                "↓{} ↑{}",
                                                crate::clash_api::format_compact_rate(self.down_speed_bps),
                                                crate::clash_api::format_compact_rate(self.up_speed_bps)
                                            )),
                                    ),
                            )
                            .child(div().flex_shrink_0().child(components::toggle_switch(
                                "sidebar-master-switch",
                                proxy_on,
                                cx.listener(|this, _, _, cx| {
                                    this.toggle_proxy();
                                    cx.notify();
                                }),
                            )))
                            .into_any_element()
                    }),
            )
            // Right column: Top Bar + Content + Bottom Status Bar
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    // Unified Seamless Surge 5 Titlebar (48px — clean, zero clutter)
                    .child(
                        div()
                            .h(px(48.0))
                            .px_6()
                            .bg(theme::bg_topbar())
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            // Left: Sidebar toggle + Bold macOS page title + truncated status hint
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .id("btn-topbar-sidebar-toggle")
                                            .w(px(28.0))
                                            .h(px(28.0))
                                            .flex_shrink_0()
                                            .rounded_lg()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.toggle_sidebar_collapsed();
                                                cx.notify();
                                            }))
                                            .child(icon(IconKind::SidebarToggle, 14.0, theme::text_secondary())),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_lg()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text_primary())
                                            .child(page_title),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_xs()
                                            .text_color(theme::text_tertiary())
                                            .child(i18n::tr(&self.status_banner)),
                                    ),
                            )
                            // Right: Fixed-width Apple controls (NEVER pushed off-screen)
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("btn-cmd-palette")
                                            .w(px(196.0))
                                            .h(px(28.0))
                                            .px_2p5()
                                            .rounded_lg()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.toggle_command_palette(window, cx);
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(icon(IconKind::Search, 12.0, theme::text_tertiary()))
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(theme::text_tertiary())
                                                            .child(i18n::t("搜索或命令...")),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .px_1()
                                                    .rounded_sm()
                                                    .bg(theme::bg_pill())
                                                    .font_family(mono_font())
                                                    .text_xs()
                                                    .text_color(theme::text_tertiary())
                                                    .child("⌘K"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("topbar-mode-cycle")
                                            .h(px(28.0))
                                            .px_2p5()
                                            .rounded_full()
                                            .bg(theme::tint_blue())
                                            .border_1()
                                            .border_color(theme::tile_border(theme::sys_blue()))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::sys_blue())
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.set_mode(mode.next());
                                                cx.notify();
                                            }))
                                            .child(i18n::proxy_mode_label(mode)),
                                    )
                                    .child(
                                        div()
                                            .id("topbar-locale-cycle")
                                            .h(px(28.0))
                                            .px_2p5()
                                            .rounded_full()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text_primary())
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.cycle_locale(cx);
                                            }))
                                            .child(i18n::current_locale().short_badge()),
                                    )
                                    .child(
                                        div()
                                            .id("btn-open-appearance")
                                            .h(px(28.0))
                                            .px_2p5()
                                            .rounded_full()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.active_tab = ActiveTab::Appearance;
                                                cx.notify();
                                            }))
                                            .child(icon(IconKind::Palette, 13.0, theme::sys_indigo()))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(theme::text_primary())
                                                    .child(i18n::theme_preset_label(self.config.ui.theme_preset)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-theme-toggle")
                                            .w(px(28.0))
                                            .h(px(28.0))
                                            .rounded_full()
                                            .bg(theme::bg_group())
                                            .border_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_row_hover()))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.toggle_theme();
                                                cx.notify();
                                            }))
                                            .child(icon(
                                                if light_mode {
                                                    IconKind::Moon
                                                } else {
                                                    IconKind::Sun
                                                },
                                                14.0,
                                                theme::text_secondary(),
                                            )),
                                    ),
                            ),
                    )
                    // Main scrollable view
                    .child(
                        div()
                            .id("main-scroll-area")
                            .flex_1()
                            .overflow_y_scroll()
                            .p_5()
                            .child(match active {
                                ActiveTab::Overview => {
                                    views::overview::render_overview(self, cx).into_any_element()
                                }
                                ActiveTab::ExitLab => {
                                    views::exit_lab::render_exit_lab(self, cx).into_any_element()
                                }
                                ActiveTab::Activity => {
                                    views::activity::render_activity(self, cx).into_any_element()
                                }
                                ActiveTab::Nodes => {
                                    views::nodes::render_nodes(self, cx).into_any_element()
                                }
                                ActiveTab::Apps => {
                                    views::apps::render_apps(self, cx).into_any_element()
                                }
                                ActiveTab::Rules => {
                                    views::rules::render_rules(self, cx).into_any_element()
                                }
                                ActiveTab::Modules => {
                                    views::modules::render_modules(self, cx).into_any_element()
                                }
                                ActiveTab::Capture => {
                                    views::capture::render_capture(self, cx).into_any_element()
                                }
                                ActiveTab::Toolkit => {
                                    views::toolkit::render_toolkit(self, cx).into_any_element()
                                }
                                ActiveTab::Logs => {
                                    views::logs::render_logs(self, cx).into_any_element()
                                }
                                ActiveTab::DnsSettings => {
                                    views::dns::render_dns_settings(self, cx).into_any_element()
                                }
                                ActiveTab::Appearance => {
                                    views::appearance::render_appearance(self, cx).into_any_element()
                                }
                            }),
                    )
                    // Surge-style 28px Bottom Status Bar
                    .child(
                        div()
                            .h(px(28.0))
                            .px_4()
                            .bg(theme::bg_sidebar())
                            .border_t_1()
                            .border_color(theme::border_hairline())
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .font_family(mono_font())
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .child(format!(
                                        "↑{}  ↓{}",
                                        crate::clash_api::format_compact_rate(self.up_speed_bps),
                                        crate::clash_api::format_compact_rate(self.down_speed_bps)
                                    ))
                                    .child(crate::i18n::t1("连接 {0}", &(active_conns)))
                                    .child(format!("MITM :{}", self.config.mitm.listen_port))
                                    .child(format!("Mixed :{}", self.config.mixed_port)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .whitespace_nowrap()
                                    .text_right()
                                    .text_color(theme::text_secondary())
                                    .child(i18n::tr(&self.status_banner)),
                            ),
                    ),
            )
            // Floating Toast Stack (bottom-right above status bar, non-blocking)
            .child(render_toast_stack(self, cx))
            // Floating overlay backdrop + modals/menus
            .child(if root_has_overlay {
                render_overlays(self, window, cx).into_any_element()
            } else {
                div().into_any_element()
            })
    }
}

fn render_overlays(
    app: &NetPrismApp,
    window: &Window,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let dim = app.active_picker.is_some()
        || app.active_modal.is_some()
        || app.show_command_palette;

    // Dedicated full-screen backdrop layer BEHIND every modal/dropdown/menu so clicks
    // inside cards NEVER accidentally bubble to close the modal or hit background rows!
    let mut root = div()
        .id("overlay-root")
        .absolute()
        .inset_0()
        .occlude()
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .id("overlay-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .bg(hsla(0.0, 0.0, 0.0, if dim { 0.45 } else { 0.02 }))
                .on_scroll(|_, _, cx| cx.stop_propagation())
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| cx.stop_propagation())
                .on_click(cx.listener(|this, _, _, cx| {
                    this.close_topmost_overlay();
                    cx.notify();
                })),
        );

    if app.show_profile_menu {
        root = root.child(render_profile_dropdown(app, cx));
    }
    if let Some(modal) = app.active_modal.clone() {
        root = root.child(render_modal_sheet(app, modal, cx));
    }
    if app.active_picker.is_some() {
        root = root.child(render_policy_picker_modal(app, cx));
    }
    if app.show_command_palette {
        root = root.child(render_command_palette_modal(app, cx));
    }
    if let Some(menu) = &app.context_menu {
        root = root.child(render_context_menu(
            menu,
            app.diff_base_capture.is_some(),
            window,
            cx,
        ));
    }
    root
}

#[derive(Clone)]
enum PaletteAction {
    Builtin(&'static str),
    SwitchNode(String),
    SwitchProfile(String),
    OpenGroup,
}

struct CmdPaletteItem {
    key: String,
    title: String,
    desc: String,
    group: &'static str,
    action: PaletteAction,
}

fn build_command_palette_items(app: &NetPrismApp, q: &str) -> Vec<CmdPaletteItem> {
    let mut items = vec![
        CmdPaletteItem { key: "act-proxy".into(), title: crate::i18n::t("切换代理总开关 (TUN / 系统代理)").into(), desc: crate::i18n::t("启动或停止 sing-box 核心  ⌘P").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("toggle-proxy") },
        CmdPaletteItem { key: "act-tun".into(), title: crate::i18n::t("切换增强模式 (TUN 虚拟网卡)").into(), desc: crate::i18n::t("全应用零死锁接管").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("toggle-tun") },
        CmdPaletteItem { key: "act-mitm".into(), title: crate::i18n::t("切换全协议 MITM 抓包引擎").into(), desc: "HTTP/HTTPS/WS/SOCKS5/DNS  ⌘M".into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("toggle-mitm") },
        CmdPaletteItem { key: "act-lat".into(), title: crate::i18n::t("一键节点测速 (URL-Test / TCP)").into(), desc: crate::i18n::t("并发测试全部节点延迟  ⌘T").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("run-latency") },
        CmdPaletteItem { key: "act-exitip".into(), title: crate::i18n::t("检测直连与代理出口 IP").into(), desc: crate::i18n::t("验证当前分流与节点出口").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("check-exit-ip") },
        CmdPaletteItem { key: "act-sub".into(), title: crate::i18n::t("刷新全部订阅源").into(), desc: crate::i18n::t("队列更新并保留用户自定义规则").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("refresh-subs") },
        CmdPaletteItem { key: "act-env".into(), title: crate::i18n::t("复制终端代理环境变量 (HTTP_PROXY / ALL_PROXY)").into(), desc: crate::i18n::t("含完整内网 NO_PROXY 白名单").into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("copy-env") },
        CmdPaletteItem { key: "act-theme".into(), title: i18n::t("切换下一套视觉主题").into(), desc: i18n::t("碳灰 / 白瓷 / 漫画波普 / 樱花 / 赛博").into(), group: i18n::t("快捷操作"), action: PaletteAction::Builtin("toggle-theme") },
        CmdPaletteItem { key: "lang-auto".into(), title: "Language: Auto (Follow System)".into(), desc: i18n::t("跟随系统 (Auto)").into(), group: "Language", action: PaletteAction::Builtin("lang-auto") },
        CmdPaletteItem { key: "lang-zh-cn".into(), title: "Language: 简体中文 (zh-CN)".into(), desc: "Simplified Chinese".into(), group: "Language", action: PaletteAction::Builtin("lang-zh-cn") },
        CmdPaletteItem { key: "lang-zh-tw".into(), title: "Language: 繁體中文 (zh-TW)".into(), desc: "Traditional Chinese".into(), group: "Language", action: PaletteAction::Builtin("lang-zh-tw") },
        CmdPaletteItem { key: "lang-en-us".into(), title: "Language: English (en-US)".into(), desc: "English".into(), group: "Language", action: PaletteAction::Builtin("lang-en-us") },
        CmdPaletteItem { key: "lang-ja-jp".into(), title: "Language: 日本語 (ja-JP)".into(), desc: "Japanese".into(), group: "Language", action: PaletteAction::Builtin("lang-ja-jp") },
        CmdPaletteItem { key: "act-rail".into(), title: crate::i18n::t("折叠 / 展开侧边栏 (Icon Rail)").into(), desc: "快捷键  ⌘\\".into(), group: crate::i18n::t("快捷操作"), action: PaletteAction::Builtin("toggle-sidebar") },
        CmdPaletteItem { key: "go-radar".into(), title: crate::i18n::t("端口与路由雷达 (lsof / 冲突自检)").into(), desc: crate::i18n::t("查看监听端口、一键 Kill 占用进程").into(), group: crate::i18n::t("瑞士军刀"), action: PaletteAction::Builtin("go-radar") },
        CmdPaletteItem { key: "go-dns-lab".into(), title: crate::i18n::t("多源并行 DNS 实验室 (dig 防污染)").into(), desc: crate::i18n::t("对比 OS / 本地 / 1.1.1.1 / 8.8.8.8").into(), group: crate::i18n::t("瑞士军刀"), action: PaletteAction::Builtin("go-dns-lab") },
        CmdPaletteItem { key: "go-scan".into(), title: crate::i18n::t("并发端口与服务 Banner 探测 (Nmap)").into(), desc: crate::i18n::t("读取 SSH/HTTP/DB 服务指纹").into(), group: crate::i18n::t("瑞士军刀"), action: PaletteAction::Builtin("go-scan") },
        CmdPaletteItem { key: "go-sock".into(), title: crate::i18n::t("Raw Socket 终端 & 端口转发 (nc / ssh -L)").into(), desc: crate::i18n::t("TCP/UDP/TLS 原始包收发").into(), group: crate::i18n::t("瑞士军刀"), action: PaletteAction::Builtin("go-sock") },
        CmdPaletteItem { key: "go-dec".into(), title: crate::i18n::t("极客编解码与 Diff 对比器 (Decoder)").into(), desc: "Base64 / URL / JWT / SHA-256 / MD5".into(), group: crate::i18n::t("瑞士军刀"), action: PaletteAction::Builtin("go-dec") },
        CmdPaletteItem { key: "go-ws".into(), title: crate::i18n::t("Wireshark 实时虚拟网卡抓包").into(), desc: crate::i18n::t("分层协议剖析 + .pcap 导出").into(), group: crate::i18n::t("抓包逆向"), action: PaletteAction::Builtin("go-wireshark") },
        CmdPaletteItem { key: "go-rep".into(), title: crate::i18n::t("Repeater HTTP 请求重放编辑器").into(), desc: crate::i18n::t("修改重发并高亮对比 Diff").into(), group: crate::i18n::t("抓包逆向"), action: PaletteAction::Builtin("go-repeater") },
        CmdPaletteItem { key: "go-chaos".into(), title: crate::i18n::t("弱网与混沌模拟 (延迟 / 限速 / 丢包)").into(), desc: crate::i18n::t("前端/App 弱网联调测试").into(), group: crate::i18n::t("抓包逆向"), action: PaletteAction::Builtin("go-chaos") },
        CmdPaletteItem { key: "go-analytics".into(), title: crate::i18n::t("流量排行与历史连接统计").into(), desc: crate::i18n::t("Top 应用 / Top 域名 / Top 节点").into(), group: crate::i18n::t("监控分析"), action: PaletteAction::Builtin("go-analytics") },
        CmdPaletteItem { key: "go-dns-sys".into(), title: crate::i18n::t("零坑 TUN 与防死锁保护设置 (Termius/SSH)").into(), desc: crate::i18n::t("免 Sniff 端口、路由排除、MTU").into(), group: crate::i18n::t("系统设置"), action: PaletteAction::Builtin("go-dns-sys") },
        CmdPaletteItem { key: "go-appearance".into(), title: crate::i18n::t("个性外观、强调色与壁纸定制").into(), desc: crate::i18n::t("5 套主题 + 7 种强调色 + 背景壁纸").into(), group: crate::i18n::t("个性定制"), action: PaletteAction::Builtin("go-appearance") },
    ];

    for p in &app.profile_store.profiles {
        items.push(CmdPaletteItem {
            key: format!("prof-{}", p.id),
            title: crate::i18n::t1("切换配置 Profile: {0}", &(p.name)),
            desc: if p.id == app.profile_store.active_id {
                crate::i18n::t("当前使用中").into()
            } else {
                p.file_name.clone()
            },
            group: crate::i18n::t("配置文件"),
            action: PaletteAction::SwitchProfile(p.id.clone()),
        });
    }

    for g in &app.config.policy_groups {
        items.push(CmdPaletteItem {
            key: format!("grp-{}", g.id),
            title: crate::i18n::t1("策略组: {0}", &(g.tag)),
            desc: crate::i18n::t2("{0} · 当前选中 {1}", &(crate::i18n::policy_group_kind_label(g.kind)), &(g.selected)),
            group: crate::i18n::t("策略组"),
            action: PaletteAction::OpenGroup,
        });
    }

    for n in app
        .config
        .nodes
        .iter()
        .filter(|n| !matches!(n.protocol, netprism_core::ProxyProtocol::Direct | netprism_core::ProxyProtocol::Block))
    {
        let lat = n
            .latency_ms
            .map(|ms| format!("{} ms", ms))
            .unwrap_or_else(|| crate::i18n::t("未测速").into());
        items.push(CmdPaletteItem {
            key: format!("node-{}", n.id),
            title: crate::i18n::t1("切换节点: {0}", &(n.tag)),
            desc: format!("{} · {}:{} · {}", n.protocol.short_label(), n.server, n.port, lat),
            group: crate::i18n::t("代理节点"),
            action: PaletteAction::SwitchNode(n.tag.clone()),
        });
    }

    items
        .into_iter()
        .filter(|it| {
            q.is_empty()
                || it.title.to_ascii_lowercase().contains(q)
                || it.desc.to_ascii_lowercase().contains(q)
                || it.group.to_ascii_lowercase().contains(q)
        })
        .take(28)
        .collect()
}

fn execute_command_palette_item(
    this: &mut NetPrismApp,
    action: PaletteAction,
    cx: &mut Context<NetPrismApp>,
) {
    this.show_command_palette = false;
    match action {
        PaletteAction::SwitchNode(tag) => {
            if let Some(gid) = this
                .config
                .policy_groups
                .iter()
                .find(|g| g.tag == "Proxy" && g.members.contains(&tag))
                .map(|g| g.id.clone())
            {
                this.select_group_member(&gid, &tag);
            } else {
                this.set_default_outbound(&tag);
            }
        }
        PaletteAction::SwitchProfile(pid) => {
            this.switch_profile(&pid, cx);
        }
        PaletteAction::OpenGroup => {
            this.active_tab = ActiveTab::Nodes;
        }
        PaletteAction::Builtin(cid) => match cid {
            "toggle-proxy" => this.toggle_proxy(),
            "toggle-tun" => this.toggle_tun(),
            "toggle-mitm" => this.toggle_mitm(),
            "run-latency" => this.run_latency_test(),
            "check-exit-ip" => this.run_exit_ip_check(),
            "refresh-subs" => this.refresh_all_subscriptions(),
            "copy-env" => this.copy_terminal_proxy_env(cx),
            "toggle-theme" => this.toggle_theme(),
            "lang-auto" => this.set_locale(netprism_core::AppLocale::Auto, cx),
            "lang-zh-cn" => this.set_locale(netprism_core::AppLocale::ZhCn, cx),
            "lang-zh-tw" => this.set_locale(netprism_core::AppLocale::ZhTw, cx),
            "lang-en-us" => this.set_locale(netprism_core::AppLocale::EnUs, cx),
            "lang-ja-jp" => this.set_locale(netprism_core::AppLocale::JaJp, cx),
            "toggle-sidebar" => this.toggle_sidebar_collapsed(),
            "go-radar" => {
                this.active_tab = ActiveTab::Toolkit;
                this.toolkit_sub_tab = ToolkitSubTab::Radar;
                this.refresh_network_radar();
            }
            "go-dns-lab" => {
                this.active_tab = ActiveTab::Toolkit;
                this.toolkit_sub_tab = ToolkitSubTab::DnsTls;
            }
            "go-scan" => {
                this.active_tab = ActiveTab::Toolkit;
                this.toolkit_sub_tab = ToolkitSubTab::ScanPath;
            }
            "go-sock" => {
                this.active_tab = ActiveTab::Toolkit;
                this.toolkit_sub_tab = ToolkitSubTab::SocketFwd;
            }
            "go-dec" => {
                this.active_tab = ActiveTab::Toolkit;
                this.toolkit_sub_tab = ToolkitSubTab::DecoderDiff;
            }
            "go-wireshark" => {
                this.active_tab = ActiveTab::Capture;
                this.capture_sub_tab = state::CaptureSubTab::Packets;
            }
            "go-repeater" => {
                this.active_tab = ActiveTab::Capture;
                this.capture_sub_tab = state::CaptureSubTab::Repeater;
            }
            "go-chaos" => {
                this.active_tab = ActiveTab::Capture;
                this.capture_sub_tab = state::CaptureSubTab::Rewrites;
            }
            "go-analytics" => {
                this.active_tab = ActiveTab::Activity;
                this.activity_sub_tab = state::ActivitySubTab::Analytics;
            }
            "go-dns-sys" => {
                this.active_tab = ActiveTab::DnsSettings;
            }
            "go-appearance" => {
                this.active_tab = ActiveTab::Appearance;
            }
            _ => {}
        },
    }
}

fn render_command_palette_modal(
    app: &NetPrismApp,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let q = app
        .cmd_palette_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let items = build_command_palette_items(app, &q);
    let sel_idx = app.cmd_palette_selected.min(items.len().saturating_sub(1));

    div()
        .id("cmd-palette-wrap")
        .absolute()
        .inset_0()
        .flex()
        .items_start()
        .justify_center()
        .pt(px(88.0))
        .on_click(cx.listener(|this, _, _, cx| {
            this.show_command_palette = false;
            cx.notify();
        }))
        .child(
            div()
                .id("cmd-palette-card")
                .w(px(600.0))
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .shadow_lg()
                .overflow_hidden()
                .flex()
                .flex_col()
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .p_3()
                        .border_b_1()
                        .border_color(theme::border_hairline())
                        .child(app.cmd_palette_input.clone()),
                )
                .child(
                    div()
                        .id("cmd-palette-list")
                        .max_h(px(390.0))
                        .overflow_y_scroll()
                        .p_2()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .children(items.into_iter().enumerate().map(|(i, it)| {
                            let action = it.action.clone();
                            let is_sel = i == sel_idx;
                            div()
                                .id(SharedString::from(format!("cmd-{}", it.key)))
                                .px_3()
                                .py_2()
                                .rounded_lg()
                                .bg(if is_sel {
                                    theme::tint_blue()
                                } else {
                                    gpui::rgba(0x00000000)
                                })
                                .hover(|s| s.bg(theme::bg_row_hover()))
                                .cursor_pointer()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    execute_command_palette_item(this, action.clone(), cx);
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(if is_sel {
                                                    theme::sys_blue()
                                                } else {
                                                    theme::text_primary()
                                                })
                                                .child(it.title),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme::text_tertiary())
                                                .child(it.desc),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(it.group),
                                )
                        })),
                ),
        )
}

fn render_toast_stack(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    if app.toasts.is_empty() {
        return div().into_any_element();
    }
    div()
        .absolute()
        .right(px(16.0))
        .bottom(px(40.0))
        .flex()
        .flex_col()
        .gap_2()
        .children(app.toasts.iter().cloned().map(|t| {
            let tid = t.id;
            let accent = match t.level {
                state::ToastLevel::Success => theme::sys_green(),
                state::ToastLevel::Warn => theme::sys_amber(),
                state::ToastLevel::Error => theme::sys_red(),
                state::ToastLevel::Info => theme::sys_blue(),
            };
            div()
                .id(SharedString::from(format!("toast-{}", tid)))
                .w(px(360.0))
                .max_w(px(360.0))
                .overflow_hidden()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .shadow_lg()
                .cursor_pointer()
                .flex()
                .flex_row()
                .items_stretch()
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.dismiss_toast(tid);
                    cx.notify();
                }))
                .child(div().w(px(4.0)).flex_shrink_0().bg(accent))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px_3()
                        .py_2()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme::text_primary())
                                .child(t.text),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_xs()
                                .text_color(theme::text_tertiary())
                                .child("×"),
                        ),
                )
        }))
        .into_any_element()
}

fn render_modal_sheet(
    app: &NetPrismApp,
    modal: ActiveModal,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let (title, body, on_submit_label, modal_action): (
        &'static str,
        gpui::AnyElement,
        &'static str,
        ActiveModal,
    ) = match modal.clone() {
        ActiveModal::EditRouteRule(editing_id) => {
            let is_edit = editing_id.is_some();
            let kind_hint = match app.new_rule_kind {
                RuleKind::GeoSite => crate::i18n::t("示例：youtube、google、openai、github、telegram、netflix、category-ads-all、cn"),
                RuleKind::GeoIp => crate::i18n::t("示例：cn、private、us、jp"),
                RuleKind::DomainSuffix => crate::i18n::t("示例：google.com、youtube.com、openai.com"),
                RuleKind::Domain => crate::i18n::t("示例：api.openai.com"),
                RuleKind::DomainKeyword => crate::i18n::t("示例：steamcontent、googlevideo"),
                RuleKind::IpCidr => crate::i18n::t("示例：192.168.0.0/16、10.0.0.0/8"),
                RuleKind::Port => crate::i18n::t("示例：22 或 22, 2222 或 6443"),
                RuleKind::ProcessName => crate::i18n::t("示例：curl,wget 或 Steam 或 Termius"),
                RuleKind::RuleSet => crate::i18n::t("示例：https://example.com/rules/custom.srs 或规则集 Tag"),
            };
            (
                if is_edit { crate::i18n::t("编辑分流规则") } else { crate::i18n::t("新增分流规则") },
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("1. 选择规则类型")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap_1p5()
                                    .children(RuleKind::all().into_iter().map(|kind| {
                                        let active = app.new_rule_kind == kind;
                                        div()
                                            .id(SharedString::from(format!("m-rk-{}", kind.badge())))
                                            .px_2p5()
                                            .py_1()
                                            .rounded_md()
                                            .bg(if active {
                                                theme::sys_blue()
                                            } else {
                                                theme::bg_pill()
                                            })
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if active {
                                                theme::text_on_accent()
                                            } else {
                                                theme::text_secondary()
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.new_rule_kind = kind;
                                                cx.notify();
                                            }))
                                            .child(kind.label())
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(app.rule_pattern_input.clone())
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_tertiary())
                                    .child(kind_hint),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("常用模板:")),
                            )
                            .children(
                                [
                                    ("mt-yt", "YouTube", RuleKind::GeoSite, "youtube", "Proxy"),
                                    ("mt-gg", "Google", RuleKind::GeoSite, "google", "Proxy"),
                                    ("mt-oai", "OpenAI", RuleKind::GeoSite, "openai", "Proxy"),
                                    ("mt-gh", "GitHub", RuleKind::GeoSite, "github", "Proxy"),
                                    ("mt-tg", "Telegram", RuleKind::GeoSite, "telegram", "Proxy"),
                                    ("mt-ads", crate::i18n::t("广告拦截"), RuleKind::GeoSite, "category-ads-all", "BLOCK"),
                                    ("mt-ssh", "SSH :22", RuleKind::Port, "22", "DIRECT"),
                                ]
                                .into_iter()
                                .map(|(id, lbl, k, pat, out)| {
                                    button_subtle(
                                        id,
                                        lbl,
                                        cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.new_rule_kind = k;
                                            this.new_rule_target = out.to_string();
                                            this.rule_pattern_input
                                                .update(cx, |tf, cx| tf.set_value(pat, cx));
                                            cx.notify();
                                        }),
                                    )
                                }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("目标出站:")),
                            )
                            .children(["Proxy", "DIRECT", "BLOCK"].into_iter().map(|t| {
                                let is_sel = app.new_rule_target == t;
                                div()
                                    .id(SharedString::from(format!("m-rt-{}", t)))
                                    .px_2p5()
                                    .py_1()
                                    .rounded_md()
                                    .bg(if is_sel {
                                        match t {
                                            "DIRECT" => theme::sys_green(),
                                            "BLOCK" => theme::sys_red(),
                                            _ => theme::sys_blue(),
                                        }
                                    } else {
                                        theme::bg_pill()
                                    })
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if is_sel {
                                        if matches!(t, "DIRECT" | "BLOCK") {
                                            rgb(0xffffff)
                                        } else {
                                            theme::text_on_accent()
                                        }
                                    } else {
                                        theme::text_primary()
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.new_rule_target = t.to_string();
                                        cx.notify();
                                    }))
                                    .child(t)
                            }))
                            .child(outbound_selector_pill(
                                "modal-new-rule-target",
                                crate::i18n::t1("更多: {0}", &(app.new_rule_target)),
                                theme::sys_blue(),
                                cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.open_picker(PickerTarget::NewRuleTarget, window, cx);
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(app.rule_note_input.clone())
                    .into_any_element(),
                if is_edit { crate::i18n::t("保存规则") } else { crate::i18n::t("添加规则") },
                ActiveModal::EditRouteRule(editing_id),
            )
        }
        ActiveModal::EditRewriteRule(editing_id) => {
            let is_edit = editing_id.is_some();
            (
                if is_edit {
                    crate::i18n::t("编辑改包规则 (Rewrite / Map / Script)")
                } else {
                    crate::i18n::t("新增改包规则 (Rewrite / Map / Script)")
                },
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("模板:")),
                            )
                            .child(button_subtle(
                                "rwt-mock",
                                "JSON Mock",
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.rw_name_input.update(cx, |tf, cx| tf.set_value(crate::i18n::t("Mock JSON 响应"), cx));
                                    this.rw_path_input.update(cx, |tf, cx| tf.set_value("/api/config", cx));
                                    this.rw_body_input.update(cx, |tf, cx| tf.set_value(r#"{"ok":true,"mock":true}"#, cx));
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "rwt-del-hdr",
                                crate::i18n::t("删响应头"),
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.rw_name_input.update(cx, |tf, cx| tf.set_value(crate::i18n::t("移除安全限制头"), cx));
                                    this.rw_del_hdr_input.update(cx, |tf, cx| tf.set_value("X-Powered-By, Content-Security-Policy", cx));
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "rwt-js",
                                "Surge JS",
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.rw_name_input.update(cx, |tf, cx| tf.set_value(crate::i18n::t("JS 修改 JSON 字段"), cx));
                                    this.rw_script_input.update(cx, |tf, cx| {
                                        tf.set_value(
                                            r#"let o = JSON.parse($response.body); o.vip = true; $done({body: JSON.stringify(o)});"#,
                                            cx,
                                        )
                                    });
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(app.rw_name_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.rw_host_input.clone()))
                            .child(div().flex_1().child(app.rw_path_input.clone())),
                    )
                    .child(app.rw_body_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.rw_map_local_file_input.clone()))
                            .child(button_subtle(
                                "rw-pick-local-file",
                                crate::i18n::t("选文件"),
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.pick_map_local_file(cx);
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(app.rw_map_remote_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.rw_req_hdr_input.clone()))
                            .child(div().flex_1().child(app.rw_resp_hdr_input.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.rw_url_regex_input.clone()))
                            .child(div().flex_1().child(app.rw_url_redirect_input.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.rw_replace_from_input.clone()))
                            .child(div().flex_1().child(app.rw_replace_to_input.clone())),
                    )
                    .child(app.rw_del_hdr_input.clone())
                    .child(app.rw_script_input.clone())
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_tertiary())
                            .child(crate::i18n::t("支持多条规则叠加生效；支持完整 Surge JS ($request/$response/$done) 或精简 DSL (resp.json_set)")),
                    )
                    .into_any_element(),
                if is_edit { crate::i18n::t("保存修改") } else { crate::i18n::t("添加改包规则") },
                ActiveModal::EditRewriteRule(editing_id),
            )
        }
        ActiveModal::EditProxyNode(editing_id) => {
            use netprism_core::ProxyProtocol;
            let is_edit = editing_id.is_some();
            let cur_proto = app.node_edit_proto;
            let protos = [
                ProxyProtocol::Shadowsocks,
                ProxyProtocol::Trojan,
                ProxyProtocol::Vless,
                ProxyProtocol::Vmess,
                ProxyProtocol::Hysteria2,
                ProxyProtocol::Tuic,
                ProxyProtocol::Socks5,
                ProxyProtocol::Http,
                ProxyProtocol::WireGuard,
                ProxyProtocol::Ssh,
            ];
            (
                if is_edit { crate::i18n::t("编辑代理节点") } else { crate::i18n::t("手动添加代理节点") },
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap_1p5()
                            .children(protos.into_iter().map(|p| {
                                let active = cur_proto == p;
                                div()
                                    .id(SharedString::from(format!("np-proto-{}", p.short_label())))
                                    .px_2p5()
                                    .py_1()
                                    .rounded_md()
                                    .bg(if active { theme::sys_blue() } else { theme::bg_pill() })
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if active {
                                        theme::text_on_accent()
                                    } else {
                                        theme::text_secondary()
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.node_edit_proto = p;
                                        if matches!(
                                            p,
                                            ProxyProtocol::Trojan
                                                | ProxyProtocol::Hysteria2
                                                | ProxyProtocol::Tuic
                                        ) {
                                            this.node_edit_tls = true;
                                        }
                                        cx.notify();
                                    }))
                                    .child(p.short_label())
                            })),
                    )
                    .child(app.node_tag_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.node_server_input.clone()))
                            .child(div().w(px(120.0)).child(app.node_port_input.clone())),
                    )
                    .child(app.node_secret_input.clone())
                    .child(app.node_method_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.node_sni_input.clone()))
                            .child(div().flex_1().child(app.node_ws_path_input.clone())),
                    )
                    .child(app.node_detour_input.clone())
                    .children((cur_proto == ProxyProtocol::WireGuard).then(|| {
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.node_wg_addr_input.clone()))
                            .child(div().flex_1().child(app.node_wg_peer_pk_input.clone()))
                    }))
                    .children((cur_proto == ProxyProtocol::Ssh).then(|| {
                        app.node_ssh_key_input.clone()
                    }))
                    .children(
                        matches!(
                            cur_proto,
                            ProxyProtocol::Vless
                                | ProxyProtocol::Vmess
                                | ProxyProtocol::Trojan
                                | ProxyProtocol::Hysteria2
                                | ProxyProtocol::Tuic
                        )
                        .then(|| {
                            div()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap_2()
                                        .child(div().flex_1().child(app.node_reality_pk_input.clone()))
                                        .child(div().flex_1().child(app.node_reality_sid_input.clone())),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap_2()
                                        .child(div().flex_1().child(app.node_ws_host_input.clone()))
                                        .child(div().flex_1().child(app.node_grpc_svc_input.clone())),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap_2()
                                        .child(div().flex_1().child(app.node_alpn_input.clone()))
                                        .child(div().flex_1().child(app.node_obfs_input.clone()))
                                        .child(div().flex_1().child(app.node_obfs_pw_input.clone())),
                                )
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(button_subtle(
                                "np-parse-clip",
                                crate::i18n::t("从剪贴板解析 URI"),
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.parse_node_from_clipboard(cx);
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "np-toggle-tls",
                                if app.node_edit_tls { crate::i18n::t("✓ 启用 TLS") } else { crate::i18n::t("关闭 TLS") },
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.node_edit_tls = !this.node_edit_tls;
                                    cx.notify();
                                }),
                            ))
                            .child(button_subtle(
                                "np-toggle-insecure",
                                if app.node_edit_skip_cert {
                                    crate::i18n::t("✓ 跳过证书校验")
                                } else {
                                    crate::i18n::t("校验 TLS 证书")
                                },
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.node_edit_skip_cert = !this.node_edit_skip_cert;
                                    cx.notify();
                                }),
                            )),
                    )
                    .into_any_element(),
                if is_edit { crate::i18n::t("保存节点") } else { crate::i18n::t("添加节点") },
                ActiveModal::EditProxyNode(editing_id),
            )
        }
        ActiveModal::EditPolicyGroup(editing_id) => {
            use netprism_core::{PolicyGroup, PolicyGroupKind};
            let is_edit = editing_id.is_some();
            let cur_kind = app.grp_new_kind;
            let inc_val = app.grp_include_input.read(cx).value().trim().to_string();
            let exc_val = app.grp_exclude_input.read(cx).value().trim().to_string();
            let preview_grp = PolicyGroup {
                id: "preview".into(),
                tag: "preview".into(),
                kind: cur_kind,
                members: Vec::new(),
                selected: "DIRECT".into(),
                test_url: String::new(),
                include_filter: (!inc_val.is_empty()).then_some(inc_val),
                exclude_filter: (!exc_val.is_empty()).then_some(exc_val),
                interval_secs: 180,
                tolerance_ms: 50,
            };
            let preview_count = preview_grp.resolve_members(&app.config.nodes).len();
            (
                if is_edit {
                    crate::i18n::t("编辑策略组 (Policy Group)")
                } else {
                    crate::i18n::t("新建策略组 (Policy Group)")
                },
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .children(
                                [
                                    (PolicyGroupKind::Select, crate::i18n::t("手动选择 (select)")),
                                    (PolicyGroupKind::UrlTest, crate::i18n::t("自动测速 (url-test)")),
                                    (PolicyGroupKind::Fallback, crate::i18n::t("故障转移 (fallback)")),
                                ]
                                .into_iter()
                                .map(|(k, lbl)| {
                                    let active = cur_kind == k;
                                    div()
                                        .id(SharedString::from(format!("ng-k-{:?}", k)))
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
                                            cx.stop_propagation();
                                            this.grp_new_kind = k;
                                            cx.notify();
                                        }))
                                        .child(lbl)
                                }),
                            ),
                    )
                    .child(app.grp_name_input.clone())
                    .child(app.grp_members_input.clone())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.grp_include_input.clone()))
                            .child(div().flex_1().child(app.grp_exclude_input.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(div().flex_1().child(app.grp_interval_input.clone()))
                            .child(div().flex_1().child(app.grp_tolerance_input.clone())),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::sys_teal())
                            .child(crate::i18n::t1("正则实时预览：当前筛选命中 {0} 个节点（成员留空且无筛选时自动纳入全部节点）", &(preview_count))),
                    )
                    .into_any_element(),
                if is_edit { crate::i18n::t("保存策略组") } else { crate::i18n::t("创建策略组") },
                ActiveModal::EditPolicyGroup(editing_id),
            )
        }
        ActiveModal::AddBreakpointRule => (
            crate::i18n::t("新增断点拦截规则"),
            div()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(app.bp_host_input.clone())
                .child(app.bp_path_input.clone())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_secondary())
                                .child(crate::i18n::t("拦截阶段:")),
                        )
                        .child(button_subtle(
                            "modal-bp-phase",
                            if app.new_bp_response {
                                crate::i18n::t("RESPONSE (响应阶段)")
                            } else {
                                crate::i18n::t("REQUEST (请求阶段 · 可改写转发)")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.new_bp_response = !this.new_bp_response;
                                cx.notify();
                            }),
                        )),
                )
                .into_any_element(),
            crate::i18n::t("添加断点"),
            ActiveModal::AddBreakpointRule,
        ),
        ActiveModal::AddModule => (
            crate::i18n::t("创建自定义模块 (Surge Module)"),
            div()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(app.mod_name_input.clone())
                .child(app.mod_domain_input.clone())
                .into_any_element(),
            crate::i18n::t("创建模块"),
            ActiveModal::AddModule,
        ),
        ActiveModal::ImportSgModule => (
            crate::i18n::t("导入 Surge .sgmodule 模块 (支持本地文本或 https:// URL)"),
            div()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_secondary())
                        .child(crate::i18n::t("粘贴 .sgmodule 内容或远程订阅 URL，将自动下载并解析 script-path=https://... 中的 JS 脚本")),
                )
                .child(app.sgmodule_input.clone())
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("留空直接点「导入模块」将载入内置演示 .sgmodule 模块。")),
                )
                .into_any_element(),
            crate::i18n::t("导入模块"),
            ActiveModal::ImportSgModule,
        ),
        ActiveModal::AddCronScript => (
            crate::i18n::t("新建定时脚本 (Surge Cron Script)"),
            div()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(app.cron_name_input.clone())
                .child(app.cron_script_input.clone())
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_tertiary())
                        .child(crate::i18n::t("支持 $persistentStore.read/write、$notification.post 与 console.log，默认每 300s 执行一次")),
                )
                .into_any_element(),
            crate::i18n::t("创建定时脚本"),
            ActiveModal::AddCronScript,
        ),
        ActiveModal::AttachExtraMatcher(rule_id) => {
            let rname = app
                .config
                .app_rules
                .iter()
                .find(|r| r.id == rule_id)
                .map(|r| r.display_name.clone())
                .unwrap_or_else(|| crate::i18n::t("应用规则").into());
            (
                crate::i18n::t("附加子进程 / 目录"),
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child(crate::i18n::t1("归入分组: {0}（与主程序共用同一代理节点）", &(rname))),
                    )
                    .child(app.app_extra_matcher_input.clone())
                    .into_any_element(),
                crate::i18n::t("附加到分组"),
                ActiveModal::AttachExtraMatcher(rule_id),
            )
        }
        ActiveModal::EditSubscription(sub_id) => {
            let is_local = app
                .config
                .subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .map(|s| s.is_local)
                .unwrap_or(false);
            (
                if is_local {
                    crate::i18n::t("编辑本地配置文件源")
                } else {
                    crate::i18n::t("编辑远程订阅源")
                },
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child(crate::i18n::t("显示名称")),
                    )
                    .child(app.sub_edit_name_input.clone())
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child(if is_local {
                                crate::i18n::t("本地文件路径")
                            } else {
                                crate::i18n::t("订阅 URL 地址")
                            }),
                    )
                    .child(app.sub_edit_url_input.clone())
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child(crate::i18n::t("自动更新间隔（小时，0 表示仅手动）")),
                    )
                    .child(app.sub_edit_interval_input.clone())
                    .into_any_element(),
                crate::i18n::t("保存订阅"),
                ActiveModal::EditSubscription(sub_id),
            )
        }
        ActiveModal::ViewEditSubscriptionFile(sub_id) => {
            let sub_name = app
                .config
                .subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| crate::i18n::t("订阅源码").into());
            let sid_open = sub_id.clone();
            let sid_rev = sub_id.clone();
            let sid_reload = sub_id.clone();
            let raw_full = app.sub_raw_preview_text.clone();
            let path_display = if app.sub_raw_file_path.is_empty() {
                "—".to_string()
            } else {
                app.sub_raw_file_path.clone()
            };
            let trunc_notice = app.sub_raw_truncated_notice.clone();
            let preview_lines: Vec<(usize, String)> = raw_full
                .lines()
                .take(400)
                .enumerate()
                .map(|(i, l)| (i + 1, l.to_string()))
                .collect();
            let total_lines = raw_full.lines().count();
            (
                crate::i18n::t("订阅原始配置"),
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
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
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono_font())
                                    .text_xs()
                                    .text_color(theme::text_tertiary())
                                    .child(format!("{} · {}", sub_name, path_display)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .flex_shrink_0()
                                    .child(button_subtle(
                                        "btn-sub-raw-open",
                                        crate::i18n::t("外部编辑器打开"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.open_subscription_in_editor(&sid_open);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        "btn-sub-raw-reveal",
                                        crate::i18n::t("定位文件"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.reveal_subscription_file(&sid_rev);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        "btn-sub-raw-copy",
                                        crate::i18n::t("复制全文"),
                                        cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                                this.sub_raw_preview_text.clone(),
                                            ));
                                            this.push_toast(
                                                crate::state::ToastLevel::Success,
                                                crate::i18n::t("已复制订阅源码到剪贴板"),
                                            );
                                            cx.notify();
                                        }),
                                    ))
                                    .child(button_subtle(
                                        "btn-sub-raw-reload",
                                        crate::i18n::t("重载文件"),
                                        cx.listener(move |this, _, _, cx| {
                                            this.reload_subscription_raw_file(&sid_reload, cx);
                                            cx.notify();
                                        }),
                                    )),
                            ),
                    )
                    .children(trunc_notice.map(|msg| {
                        div()
                            .px_2p5()
                            .py_1p5()
                            .rounded_md()
                            .bg(theme::tint_amber())
                            .border_1()
                            .border_color(theme::sys_amber())
                            .text_xs()
                            .text_color(theme::sys_amber())
                            .child(msg)
                    }))
                    .child(
                        div()
                            .id("sub-raw-code-scroll")
                            .w_full()
                            .h(px(290.0))
                            .p_2()
                            .rounded_lg()
                            .bg(theme::bg_input())
                            .border_1()
                            .border_color(theme::border_hairline())
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .font_family(mono_font())
                            .text_xs()
                            .children(preview_lines.into_iter().map(|(ln, txt)| {
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_start()
                                    .gap_2p5()
                                    .child(
                                        div()
                                            .w(px(34.0))
                                            .flex_shrink_0()
                                            .text_color(theme::text_tertiary())
                                            .child(format!("{:>4}", ln)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_color(theme::text_primary())
                                            .child(txt),
                                    )
                            }))
                            .children((total_lines > 400).then(|| {
                                div()
                                    .pt_2()
                                    .text_color(theme::text_tertiary())
                                    .child(crate::i18n::t1(
                                        "... 共 {0} 行，完整内容请点击「外部编辑器打开」查看或编辑",
                                        &(total_lines),
                                    ))
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_secondary())
                                    .child(crate::i18n::t("粘贴替换配置（可直接粘贴新 YAML / Surge / JSON 后保存并重新解析节点）")),
                            )
                            .child(app.sub_raw_editor_input.clone()),
                    )
                    .into_any_element(),
                crate::i18n::t("保存并重新解析"),
                ActiveModal::ViewEditSubscriptionFile(sub_id),
            )
        }
    };

    let modal_w = if matches!(modal_action, ActiveModal::ViewEditSubscriptionFile(_)) {
        760.0
    } else {
        560.0
    };

    div()
        .id("modal-sheet-wrap")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .on_click(cx.listener(|this, _, _, cx| {
            this.active_modal = None;
            cx.notify();
        }))
        .child(
            div()
                .id("surge-modal-sheet")
                .w(px(modal_w))
                .max_h(px(680.0))
                .p_4()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_col()
                .gap_3p5()
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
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
                                .child(title),
                        )
                        .child(button_subtle(
                            "btn-modal-close",
                            crate::i18n::t("取消"),
                            cx.listener(|this, _, _, cx| {
                                this.active_modal = None;
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .id("modal-body-scroll")
                        .max_h(px(510.0))
                        .overflow_y_scroll()
                        .pr_1()
                        .child(body),
                )
                .child(
                    div()
                        .pt_2()
                        .border_t_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap_2()
                        .child(button_subtle(
                            "btn-modal-cancel",
                            crate::i18n::t("取消"),
                            cx.listener(|this, _, _, cx| {
                                this.active_modal = None;
                                cx.notify();
                            }),
                        ))
                        .child(button_primary(
                            "btn-modal-confirm",
                            on_submit_label,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                let should_close = match &modal_action {
                                    ActiveModal::EditRouteRule(id) => {
                                        this.save_route_rule(id.as_deref(), cx)
                                    }
                                    ActiveModal::EditRewriteRule(id) => {
                                        this.save_rewrite_rule(id.as_deref(), cx)
                                    }
                                    ActiveModal::EditProxyNode(id) => {
                                        this.save_proxy_node(id.as_deref(), cx)
                                    }
                                    ActiveModal::EditPolicyGroup(id) => {
                                        this.save_policy_group(id.as_deref(), cx)
                                    }
                                    ActiveModal::AddBreakpointRule => this.add_breakpoint_rule(cx),
                                    ActiveModal::AddModule => this.add_custom_module(cx),
                                    ActiveModal::ImportSgModule => {
                                        this.import_sgmodule_input(cx);
                                        true
                                    }
                                    ActiveModal::AddCronScript => this.add_cron_script(cx),
                                    ActiveModal::AttachExtraMatcher(id) => {
                                        this.selected_app_rule_id = Some(id.clone());
                                        this.attach_extra_matcher_to_selected(cx)
                                    }
                                    ActiveModal::EditSubscription(id) => {
                                        this.save_edited_subscription(id, cx)
                                    }
                                    ActiveModal::ViewEditSubscriptionFile(id) => {
                                        this.save_subscription_raw_file(id, cx)
                                    }
                                };
                                if should_close {
                                    this.active_modal = None;
                                }
                                cx.notify();
                            }),
                        )),
                ),
        )
}

fn render_profile_dropdown(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let profiles = app.profile_store.profiles.clone();
    let active_id = app.profile_store.active_id.clone();

    div()
        .id("profile-dropdown-panel")
        .absolute()
        .top(px(86.0))
        .left(px(12.0))
        .w(px(280.0))
        .p_2p5()
        .rounded_xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .shadow_lg()
        .flex()
        .flex_col()
        .gap_2()
        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(|_, _, cx| cx.stop_propagation())
        .child(
            div()
                .px_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text_secondary())
                .child(crate::i18n::t("配置 Profile 切换")),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .children(profiles.into_iter().map(|p| {
                    let is_act = p.id == active_id;
                    let pid_sw = p.id.clone();
                    let pid_del = p.id.clone();
                    div()
                        .id(SharedString::from(format!("prof-item-{}", p.id)))
                        .px_2p5()
                        .py_1p5()
                        .rounded_md()
                        .bg(if is_act {
                            theme::bg_nav_selected()
                        } else {
                            theme::bg_group()
                        })
                        .hover(|s| {
                            s.bg(if is_act {
                                theme::sys_blue_hover()
                            } else {
                                theme::bg_row_hover()
                            })
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.switch_profile(&pid_sw, cx);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(if is_act {
                                    icon(IconKind::Check, 13.0, theme::text_on_accent())
                                        .into_any_element()
                                } else {
                                    div().w(px(13.0)).into_any_element()
                                })
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(if is_act {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(if is_act {
                                            theme::text_on_accent()
                                        } else {
                                            theme::text_primary()
                                        })
                                        .child(p.name),
                                ),
                        )
                        .child(if app.profile_store.profiles.len() > 1 {
                            button_danger_ghost(
                                SharedString::from(format!("prof-del-{}", p.id)),
                                crate::i18n::t("删"),
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.delete_profile(&pid_del, cx);
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                })),
        )
        .child(
            div()
                .pt_2()
                .border_t_1()
                .border_color(theme::border_hairline())
                .flex()
                .flex_row()
                .gap_1p5()
                .child(div().flex_1().child(app.new_profile_input.clone()))
                .child(button_primary(
                    "btn-prof-create",
                    crate::i18n::t("新建"),
                    cx.listener(|this, _, _, cx| {
                        this.create_new_profile(cx);
                        cx.notify();
                    }),
                ))
                .child(icon(IconKind::Plus, 12.0, theme::text_tertiary())),
        )
}

fn render_policy_picker_modal(
    app: &NetPrismApp,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let q = app
        .picker_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let match_q = |s: &str| q.is_empty() || s.to_ascii_lowercase().contains(&q);

    let core_groups: Vec<String> = app
        .config
        .policy_groups
        .iter()
        .map(|g| g.tag.clone())
        .filter(|t| match_q(t))
        .collect();
    let region_groups: Vec<(String, Option<u32>)> = app
        .config
        .dynamic_region_groups()
        .into_iter()
        .filter(|(r, _)| match_q(r.auto_tag) || match_q(r.name_zh))
        .map(|(r, members)| {
            let best_ms = members
                .iter()
                .filter_map(|m| app.config.nodes.iter().find(|n| n.tag == *m)?.latency_ms)
                .min();
            (r.auto_tag.to_string(), best_ms)
        })
        .collect();
    let basics: Vec<&'static str> = ["DIRECT", "BLOCK"]
        .into_iter()
        .filter(|t| match_q(t))
        .collect();
    let nodes: Vec<_> = app
        .config
        .nodes
        .iter()
        .filter(|n| {
            !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                && app.config.is_node_source_enabled(n)
                && !netprism_core::is_info_dummy_node(&n.tag)
                && match_q(&n.tag)
        })
        .cloned()
        .collect();

    let sec_hdr = |lbl: &'static str| {
        div()
            .px_2()
            .pt_2()
            .pb_0p5()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme::text_tertiary())
            .child(lbl)
    };

    let row_item = |id_key: String, tag: String, badge: String, badge_color: gpui::Rgba, ico: IconKind, ico_color: gpui::Rgba, cx: &mut Context<NetPrismApp>| {
        let tag_pick = tag.clone();
        div()
            .id(SharedString::from(id_key))
            .px_2p5()
            .py_1p5()
            .rounded_md()
            .hover(|s| s.bg(theme::bg_row_hover()))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.apply_picker_choice(&tag_pick);
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(icon(ico, 13.0, ico_color))
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::text_primary())
                            .child(tag),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .font_family(mono_font())
                    .text_xs()
                    .text_color(badge_color)
                    .child(badge),
            )
    };

    let self_group_tag = match &app.active_picker {
        Some(PickerTarget::PolicyGroup(gid)) => app
            .config
            .policy_groups
            .iter()
            .find(|g| g.id == *gid)
            .map(|g| g.tag.clone()),
        _ => None,
    };
    let mut list_els: Vec<gpui::AnyElement> = Vec::new();
    if !core_groups.is_empty() {
        let visible_core: Vec<String> = core_groups
            .into_iter()
            .filter(|t| self_group_tag.as_deref() != Some(t.as_str()))
            .collect();
        if !visible_core.is_empty() {
            list_els.push(sec_hdr(crate::i18n::t("核心策略")).into_any_element());
            for (idx, t) in visible_core.into_iter().enumerate() {
                list_els.push(row_item(format!("pick-opt-core-{}", idx), t, crate::i18n::t("策略组").into(), theme::sys_teal(), IconKind::Policy, theme::sys_teal(), cx).into_any_element());
            }
        }
    }
    if !region_groups.is_empty() {
        list_els.push(sec_hdr(crate::i18n::t("按地区自动最快")).into_any_element());
        for (idx, (t, ms)) in region_groups.into_iter().enumerate() {
            let b = ms.map(|m| format!("{}ms", m)).unwrap_or_else(|| "URL-Test".into());
            let bc = ms.map(|m| if m < 120 { theme::sys_green() } else { theme::sys_amber() }).unwrap_or_else(theme::text_tertiary);
            list_els.push(row_item(format!("pick-opt-reg-{}", idx), t, b, bc, IconKind::Zap, theme::sys_blue(), cx).into_any_element());
        }
    }
    if !basics.is_empty() {
        list_els.push(sec_hdr(crate::i18n::t("基础出口")).into_any_element());
        for (idx, t) in basics.into_iter().enumerate() {
            let c = if t == "BLOCK" { theme::sys_red() } else { theme::sys_green() };
            list_els.push(row_item(format!("pick-opt-base-{}", idx), t.into(), if t == "BLOCK" { "REJECT".into() } else { "DIRECT".into() }, c, IconKind::Shield, c, cx).into_any_element());
        }
    }
    if !nodes.is_empty() {
        list_els.push(sec_hdr(crate::i18n::t("单个节点")).into_any_element());
        for (idx, n) in nodes.into_iter().enumerate() {
            let type_part = match (n.ip_type.as_deref(), n.isp_org.as_deref()) {
                (Some(t), Some(o)) => format!("{}·{}", t, o),
                (Some(t), None) => t.to_string(),
                (None, Some(o)) => o.to_string(),
                _ => n.protocol.short_label().to_string(),
            };
            let lat_part = n.latency_ms.map(|m| format!(" {}ms", m)).unwrap_or_default();
            let b = format!("{}{}", type_part, lat_part);
            let bc = if n.ip_type.as_deref() == Some("家宽") {
                theme::sys_green()
            } else {
                theme::text_tertiary()
            };
            list_els.push(row_item(format!("pick-opt-node-{}", idx), n.tag, b, bc, IconKind::Zap, theme::sys_blue(), cx).into_any_element());
        }
    }

    div()
        .id("policy-picker-wrap")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(|this, _, _, cx| {
            this.active_picker = None;
            cx.notify();
        }))
        .child(
            div()
                .id("policy-picker-card")
                .w(px(400.0))
                .max_h(px(480.0))
                .p_3p5()
                .rounded_xl()
                .bg(theme::bg_group())
                .border_1()
                .border_color(theme::border_hairline())
                .shadow_lg()
                .flex()
                .flex_col()
                .gap_2p5()
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
                .on_scroll(|_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(IconKind::Search, 13.0, theme::text_tertiary()))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::text_primary())
                                .child(crate::i18n::t("选择分流出口")),
                        ),
                )
                .child(app.picker_search_input.clone())
                .child(
                    div()
                        .id("picker-scroll-list")
                        .max_h(px(360.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap_0p5()
                        .on_scroll(|_, _, cx| cx.stop_propagation())
                        .children(list_els),
                ),
        )
}

fn render_context_menu(
    menu: &ContextMenuState,
    has_diff_base: bool,
    window: &Window,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement {
    let win_size = window.bounds().size;
    let win_w = f32::from(win_size.width).max(400.0);
    let win_h = f32::from(win_size.height).max(300.0);
    let menu_w = 232.0;
    let left_raw = f32::from(menu.position.x);
    let top_raw = f32::from(menu.position.y);

    let items: Vec<(&'static str, String, Box<dyn Fn(&mut NetPrismApp, &mut Context<NetPrismApp>)>)> =
        match &menu.target {
            ContextMenuTarget::CaptureFlow(ex) => {
                let host = ex.host.clone();
                let host_d = ex.host.clone();
                let host_b = ex.host.clone();
                let host_bp = ex.host.clone();
                let path_bp = ex.path.clone();
                let ex_rep = ex.clone();
                let ex_rw = ex.clone();
                let ex_fetch = ex.clone();
                let ex_py = ex.clone();
                let ex_diff_a = ex.clone();
                let ex_diff_b = ex.clone();
                let url = format!("{}://{}{}", ex.scheme, ex.host, ex.path);
                let curl = netprism_mitm::format_curl(ex);
                let mut flow_items: Vec<(&'static str, String, Box<dyn Fn(&mut NetPrismApp, &mut Context<NetPrismApp>)>)> = vec![
                    (
                        "cm-to-rep",
                        crate::i18n::t("送入 Repeater 改包重发").into(),
                        Box::new(move |app, cx| {
                            app.context_menu = None;
                            app.send_capture_to_repeater(&ex_rep, cx);
                        }),
                    ),
                    (
                        "cm-diff-a",
                        crate::i18n::t("设为 Diff 基准 (A)").into(),
                        Box::new(move |app, _| {
                            app.set_diff_base_capture(ex_diff_a.clone());
                        }),
                    ),
                ];
                if has_diff_base {
                    flow_items.push((
                        "cm-diff-b",
                        crate::i18n::t("与基准对比 Diff (B)").into(),
                        Box::new(move |app, cx| {
                            app.compare_capture_with_base(&ex_diff_b, cx);
                        }),
                    ));
                }
                flow_items.extend::<Vec<(&'static str, String, Box<dyn Fn(&mut NetPrismApp, &mut Context<NetPrismApp>)>)>>(vec![
                    (
                        "cm-copy-fetch",
                        crate::i18n::t("复制 JS Fetch 代码").into(),
                        Box::new(move |app, cx| {
                            app.copy_fetch_for_exchange(&ex_fetch, cx);
                        }),
                    ),
                    (
                        "cm-copy-py",
                        crate::i18n::t("复制 Python requests 代码").into(),
                        Box::new(move |app, cx| {
                            app.copy_python_for_exchange(&ex_py, cx);
                        }),
                    ),
                    (
                        "cm-to-rw",
                        crate::i18n::t("以此请求创建改包规则").into(),
                        Box::new(move |app, cx| {
                            app.rw_name_input.update(cx, |tf, cx| {
                                tf.set_value(crate::i18n::t1("改写 {0}", &(ex_rw.path)), cx)
                            });
                            app.rw_host_input
                                .update(cx, |tf, cx| tf.set_value(ex_rw.host.clone(), cx));
                            app.rw_path_input
                                .update(cx, |tf, cx| tf.set_value(ex_rw.path.clone(), cx));
                            app.rw_body_input.update(cx, |tf, cx| {
                                tf.set_value(ex_rw.resp_body_preview.clone(), cx)
                            });
                            app.rw_map_remote_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_replace_from_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_replace_to_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_del_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_script_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_req_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_resp_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_url_regex_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_url_redirect_input.update(cx, |tf, cx| tf.clear(cx));
                            app.rw_map_local_file_input.update(cx, |tf, cx| tf.clear(cx));
                            app.context_menu = None;
                            app.active_tab = ActiveTab::Capture;
                            app.capture_sub_tab = state::CaptureSubTab::Rewrites;
                            app.active_modal = Some(ActiveModal::EditRewriteRule(None));
                        }),
                    ),
                    (
                        "cm-add-proxy",
                        crate::i18n::t1("域名 {0} → Proxy", &(host)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host, "Proxy")),
                    ),
                    (
                        "cm-add-direct",
                        crate::i18n::t1("域名 {0} → DIRECT", &(host_d)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host_d, "DIRECT")),
                    ),
                    (
                        "cm-add-block",
                        crate::i18n::t1("域名 {0} → BLOCK", &(host_b)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host_b, "BLOCK")),
                    ),
                    (
                        "cm-add-bp",
                        crate::i18n::t("为此路径添加断点拦截").into(),
                        Box::new(move |app, _| app.quick_add_breakpoint(&host_bp, &path_bp)),
                    ),
                    (
                        "cm-replay",
                        crate::i18n::t("重放此请求 (Replay)").into(),
                        Box::new(|app, _| app.replay_selected_capture()),
                    ),
                    (
                        "cm-copy-url",
                        crate::i18n::t("复制完整 URL").into(),
                        Box::new(move |app, cx| app.copy_text(url.clone(), "URL", cx)),
                    ),
                    (
                        "cm-copy-curl",
                        crate::i18n::t("复制 cURL 命令").into(),
                        Box::new(move |app, cx| app.copy_text(curl.clone(), "cURL", cx)),
                    ),
                ]);
                flow_items
            }
            ContextMenuTarget::PacketRecord(pkt) => {
                let pid = pkt.id;
                let app_name = pkt.process_name.clone();
                let dst_host = if !pkt.remote_host.is_empty() {
                    pkt.remote_host.clone()
                } else {
                    pkt.dst_ip.clone()
                };
                let dst_host_p = dst_host.clone();
                let dst_host_d = dst_host.clone();
                let dst_host_b = dst_host.clone();
                let dst_host_f = dst_host.clone();
                let proto_neg = format!("!{}", pkt.app_proto.to_ascii_lowercase());
                let summary = format!(
                    "#{} {} {} -> {} {} {}B {}",
                    pkt.id,
                    pkt.process_name,
                    pkt.display_source(),
                    pkt.display_destination(),
                    pkt.app_proto,
                    pkt.length,
                    pkt.info
                );
                let hex_copy: String = pkt
                    .raw_ip_bytes
                    .iter()
                    .take(512)
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                vec![
                    (
                        "cm-pkt-follow",
                        crate::i18n::t("Follow Stream (追踪五元组会话)").into(),
                        Box::new(move |app, _| {
                            app.follow_stream_packet_id = Some(pid);
                            app.context_menu = None;
                        }),
                    ),
                    (
                        "cm-pkt-f-app",
                        crate::i18n::t1("仅看此应用 (app == {0})", &(app_name)),
                        Box::new(move |app, cx| {
                            app.filter_packets_by(format!("app == {}", app_name), cx);
                        }),
                    ),
                    (
                        "cm-pkt-f-host",
                        crate::i18n::t1("仅看此目标 (host contains {0})", &(dst_host_f)),
                        Box::new(move |app, cx| {
                            app.filter_packets_by(format!("host contains {}", dst_host_f), cx);
                        }),
                    ),
                    (
                        "cm-pkt-f-not",
                        crate::i18n::t1("排除此协议 ({0})", &(proto_neg)),
                        Box::new(move |app, cx| {
                            app.filter_packets_by(proto_neg.clone(), cx);
                        }),
                    ),
                    (
                        "cm-pkt-proxy",
                        format!("{} → Proxy", dst_host_p),
                        Box::new(move |app, _| app.quick_add_domain_rule(&dst_host_p, "Proxy")),
                    ),
                    (
                        "cm-pkt-direct",
                        format!("{} → DIRECT", dst_host_d),
                        Box::new(move |app, _| app.quick_add_domain_rule(&dst_host_d, "DIRECT")),
                    ),
                    (
                        "cm-pkt-block",
                        format!("{} → BLOCK", dst_host_b),
                        Box::new(move |app, _| app.quick_add_domain_rule(&dst_host_b, "BLOCK")),
                    ),
                    (
                        "cm-pkt-copy",
                        crate::i18n::t("复制数据包摘要").into(),
                        Box::new(move |app, cx| app.copy_text(summary.clone(), crate::i18n::t("数据包摘要"), cx)),
                    ),
                    (
                        "cm-pkt-hex",
                        crate::i18n::t("复制原始字节 Hex").into(),
                        Box::new(move |app, cx| app.copy_text(hex_copy.clone(), crate::i18n::t("Hex 字节流"), cx)),
                    ),
                ]
            }
            ContextMenuTarget::ActiveConn(conn) => {
                let host = conn.host.clone();
                let host_d = conn.host.clone();
                let host_b = conn.host.clone();
                let proc_name = conn.process.clone();
                let cid = conn.id.clone();
                let mut conn_items: Vec<(&'static str, String, Box<dyn Fn(&mut NetPrismApp, &mut Context<NetPrismApp>)>)> = vec![
                    (
                        "cm-c-proxy",
                        crate::i18n::t1("域名 {0} → Proxy", &(host)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host, "Proxy")),
                    ),
                    (
                        "cm-c-direct",
                        crate::i18n::t1("域名 {0} → DIRECT", &(host_d)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host_d, "DIRECT")),
                    ),
                    (
                        "cm-c-block",
                        crate::i18n::t1("域名 {0} → BLOCK", &(host_b)),
                        Box::new(move |app, _| app.quick_add_domain_rule(&host_b, "BLOCK")),
                    ),
                ];
                if !proc_name.is_empty() {
                    let pp = proc_name.clone();
                    let pd = proc_name.clone();
                    let pb = proc_name.clone();
                    conn_items.push((
                        "cm-cp-proxy",
                        crate::i18n::t1("进程 {0} → Proxy", &(proc_name)),
                        Box::new(move |app, _| app.quick_add_process_rule(&pp, "Proxy")),
                    ));
                    conn_items.push((
                        "cm-cp-direct",
                        crate::i18n::t1("进程 {0} → DIRECT", &(proc_name)),
                        Box::new(move |app, _| app.quick_add_process_rule(&pd, "DIRECT")),
                    ));
                    conn_items.push((
                        "cm-cp-block",
                        crate::i18n::t1("进程 {0} → BLOCK", &(proc_name)),
                        Box::new(move |app, _| app.quick_add_process_rule(&pb, "BLOCK")),
                    ));
                }
                conn_items.push((
                    "cm-c-kill",
                    crate::i18n::t("立即断开此连接").into(),
                    Box::new(move |app, _| app.kill_connection(&cid)),
                ));
                conn_items
            }
            ContextMenuTarget::ProxyNode(node) => {
                let nid_lat = node.id.clone();
                let nid_copy = node.id.clone();
                let nid_edit = node.id.clone();
                let nid_del = node.id.clone();
                let tag_sel = node.tag.clone();
                let tag_intel = node.tag.clone();
                let tag_unlock = node.tag.clone();
                let node_edit = node.clone();
                vec![
                    (
                        "cm-node-select",
                        crate::i18n::t("设为当前出站节点").into(),
                        Box::new(move |app, _| {
                            if let Some(pg) = app
                                .config
                                .policy_groups
                                .iter()
                                .find(|g| g.tag == "Proxy")
                                .map(|g| g.id.clone())
                            {
                                app.select_group_member(&pg, &tag_sel);
                            } else {
                                app.config.default_outbound = tag_sel.clone();
                                app.recompile();
                            }
                        }),
                    ),
                    (
                        "cm-node-ping",
                        crate::i18n::t("测速此节点").into(),
                        Box::new(move |app, _| app.test_single_node_latency(&nid_lat)),
                    ),
                    (
                        "cm-node-intel",
                        crate::i18n::t("检测家宽 / IDC 出口 IP").into(),
                        Box::new(move |app, _| app.probe_node_ip_intel(tag_intel.clone())),
                    ),
                    (
                        "cm-node-unlock",
                        crate::i18n::t("检测流媒体与 AI 解锁").into(),
                        Box::new(move |app, _| app.run_unlock_probe_for_node(tag_unlock.clone())),
                    ),
                    (
                        "cm-node-copy",
                        crate::i18n::t("复制节点分享链接").into(),
                        Box::new(move |app, cx| app.copy_node_uri(&nid_copy, cx)),
                    ),
                    (
                        "cm-node-edit",
                        crate::i18n::t("编辑节点").into(),
                        Box::new(move |app, cx| {
                            let n = node_edit.clone();
                            app.node_edit_proto = n.protocol;
                            app.node_edit_tls = n.tls;
                            app.node_edit_skip_cert = n.skip_cert_verify;
                            app.node_tag_input.update(cx, |tf, cx| tf.set_value(n.tag, cx));
                            app.node_server_input.update(cx, |tf, cx| tf.set_value(n.server, cx));
                            app.node_port_input
                                .update(cx, |tf, cx| tf.set_value(n.port.to_string(), cx));
                            app.node_secret_input
                                .update(cx, |tf, cx| tf.set_value(n.password_or_uuid, cx));
                            app.node_method_input
                                .update(cx, |tf, cx| tf.set_value(n.method_or_flow, cx));
                            app.node_sni_input
                                .update(cx, |tf, cx| tf.set_value(n.sni.unwrap_or_default(), cx));
                            app.node_ws_path_input
                                .update(cx, |tf, cx| tf.set_value(n.ws_path.unwrap_or_default(), cx));
                            app.node_detour_input
                                .update(cx, |tf, cx| tf.set_value(n.detour.unwrap_or_default(), cx));
                            app.node_reality_pk_input.update(cx, |tf, cx| {
                                tf.set_value(n.reality_public_key.unwrap_or_default(), cx)
                            });
                            app.node_reality_sid_input.update(cx, |tf, cx| {
                                tf.set_value(n.reality_short_id.unwrap_or_default(), cx)
                            });
                            app.node_ws_host_input
                                .update(cx, |tf, cx| tf.set_value(n.ws_host.unwrap_or_default(), cx));
                            app.node_grpc_svc_input.update(cx, |tf, cx| {
                                tf.set_value(n.grpc_service_name.unwrap_or_default(), cx)
                            });
                            app.node_alpn_input
                                .update(cx, |tf, cx| tf.set_value(n.alpn.join(","), cx));
                            app.node_obfs_input
                                .update(cx, |tf, cx| tf.set_value(n.obfs.unwrap_or_default(), cx));
                            app.node_obfs_pw_input.update(cx, |tf, cx| {
                                tf.set_value(n.obfs_password.unwrap_or_default(), cx)
                            });
                            app.node_wg_addr_input.update(cx, |tf, cx| {
                                tf.set_value(n.wg_local_address.unwrap_or_default(), cx)
                            });
                            app.node_wg_peer_pk_input.update(cx, |tf, cx| {
                                tf.set_value(n.wg_peer_public_key.unwrap_or_default(), cx)
                            });
                            app.node_ssh_key_input.update(cx, |tf, cx| {
                                tf.set_value(n.ssh_private_key.unwrap_or_default(), cx)
                            });
                            app.active_modal = Some(ActiveModal::EditProxyNode(Some(nid_edit.clone())));
                        }),
                    ),
                    (
                        "cm-node-delete",
                        crate::i18n::t("删除节点").into(),
                        Box::new(move |app, _| app.delete_node(&nid_del)),
                    ),
                ]
            }
        };

    let est_h = (items.len() as f32 * 28.0) + 16.0;
    let left = px(left_raw.clamp(12.0, (win_w - menu_w - 12.0).max(12.0)));
    let top = px(top_raw.clamp(12.0, (win_h - est_h - 12.0).max(12.0)));

    div()
        .id("context-menu-panel")
        .absolute()
        .left(left)
        .top(top)
        .w(px(menu_w))
        .p_1p5()
        .rounded_xl()
        .bg(theme::bg_group())
        .border_1()
        .border_color(theme::border_hairline())
        .shadow_lg()
        .flex()
        .flex_col()
        .gap_0p5()
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .on_click(|_, _, cx| cx.stop_propagation())
        .children(items.into_iter().map(|(id, label, action)| {
            div()
                .id(id)
                .px_2p5()
                .py_1p5()
                .rounded_md()
                .truncate()
                .hover(|s| s.bg(theme::sys_blue()).text_color(theme::text_on_accent()))
                .text_xs()
                .text_color(theme::text_primary())
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.context_menu = None;
                    action(this, cx);
                    cx.notify();
                }))
                .child(label)
        }))
}

#[allow(clippy::too_many_arguments)]
fn nav_item_custom(
    id: SharedString,
    ico: IconKind,
    label: &'static str,
    badge: Option<String>,
    alert: bool,
    collapsed: bool,
    tab: ActiveTab,
    active: ActiveTab,
    cx: &mut Context<NetPrismApp>,
) -> impl IntoElement + use<> {
    let selected = tab == active;
    let fg = if selected {
        theme::text_on_accent()
    } else {
        theme::text_primary()
    };
    let ico_color = if selected {
        theme::text_on_accent()
    } else {
        theme::text_secondary()
    };
    div()
        .id(id)
        .px(px(if collapsed { 0.0 } else { 10.0 }))
        .py_1p5()
        .rounded_lg()
        .bg(if selected {
            theme::bg_nav_selected()
        } else {
            gpui::rgba(0x00000000)
        })
        .hover(|s| {
            s.bg(if selected {
                theme::bg_nav_selected()
            } else {
                theme::bg_row_hover()
            })
        })
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .text_sm()
        .font_weight(if selected {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_color(fg)
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.active_tab = tab;
            if tab == ActiveTab::Toolkit
                && this.listening_ports.is_empty()
                && !this.radar_loading
            {
                this.refresh_network_radar();
            }
            cx.notify();
        }))
        .child(if collapsed {
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_center()
                .child(icon(ico, 17.0, ico_color))
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(ico, 15.0, ico_color))
                .child(label)
                .into_any_element()
        })
        .children((!collapsed).then(|| badge).flatten().map(|b| {
            div()
                .px_1p5()
                .py(px(1.0))
                .rounded_full()
                .bg(if selected {
                    gpui::rgba(0xffffff33)
                } else if alert {
                    theme::tint_amber()
                } else {
                    theme::bg_pill()
                })
                .font_family(mono_font())
                .text_xs()
                .text_color(if selected {
                    theme::text_on_accent()
                } else if alert {
                    theme::sys_amber()
                } else {
                    theme::text_tertiary()
                })
                .child(b)
        }))
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "netprism_app=info,netprism_mitm=info".into()),
        )
        .init();

    state::install_production_panic_hook(netprism_platform::default_data_dir());

    let quit_mode = if cfg!(target_os = "macos") {
        gpui::QuitMode::Explicit
    } else {
        gpui::QuitMode::Default
    };
    let app = application().with_quit_mode(quit_mode);
    app.on_reopen(|cx: &mut App| {
        if cx.windows().is_empty() {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                open_main_window(cx, entity);
            }
        } else {
            cx.activate(true);
        }
    });
    app.run(|cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("cmd-q", QuitApp, None),
            KeyBinding::new("cmd-w", CloseWindow, None),
            KeyBinding::new("cmd-h", HideApp, None),
            KeyBinding::new("alt-cmd-h", HideOthers, None),
            KeyBinding::new("cmd-m", MinimizeWindow, None),
            KeyBinding::new("cmd-,", OpenSettings, None),
            KeyBinding::new("cmd-p", ToggleProxyAction, None),
            KeyBinding::new("cmd-t", TestLatencyAction, None),
            KeyBinding::new("cmd-shift-m", ToggleMitmAction, None),
        ]);

        cx.on_action(|_: &QuitApp, cx| cx.quit());
        cx.on_action(|_: &HideApp, cx| cx.hide());
        cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
        cx.on_action(|_: &CloseWindow, cx| {
            if let Some(w) = cx.active_window() {
                let _ = w.update(cx, |_, window, _| window.remove_window());
            }
        });
        cx.on_action(|_: &MinimizeWindow, cx| {
            if let Some(w) = cx.active_window() {
                let _ = w.update(cx, |_, window, _| window.minimize_window());
            }
        });
        cx.on_action(|_: &OpenMainWindow, cx| {
            if cx.windows().is_empty() {
                if let Some(shared) = cx.try_global::<SharedAppState>() {
                    let entity = shared.0.clone();
                    open_main_window(cx, entity);
                }
            } else {
                cx.activate(true);
            }
        });
        cx.on_action(|_: &OpenSettings, cx| {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                entity.update(cx, |a, cx| {
                    a.active_tab = ActiveTab::DnsSettings;
                    cx.notify();
                });
                if cx.windows().is_empty() {
                    open_main_window(cx, entity);
                } else {
                    cx.activate(true);
                }
            }
        });
        cx.on_action(|_: &ToggleProxyAction, cx| {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                entity.update(cx, |a, cx| {
                    a.toggle_proxy();
                    cx.notify();
                });
            }
        });
        cx.on_action(|_: &TestLatencyAction, cx| {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                entity.update(cx, |a, cx| {
                    a.run_latency_test();
                    cx.notify();
                });
            }
        });
        cx.on_action(|_: &ToggleMitmAction, cx| {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                entity.update(cx, |a, cx| {
                    a.toggle_mitm();
                    cx.notify();
                });
            }
        });

        let app_entity = cx.new(|cx| NetPrismApp::new(cx));
        cx.set_global(SharedAppState(app_entity.clone()));
        cx.set_menus(build_app_menus());
        cx.on_app_quit(|cx: &mut App| {
            if let Some(shared) = cx.try_global::<SharedAppState>() {
                let entity = shared.0.clone();
                entity.update(cx, |a, _| a.shutdown_cleanly());
            }
            async {}
        })
        .detach();

        open_main_window(cx, app_entity);
    });
}
