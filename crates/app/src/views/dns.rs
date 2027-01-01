use crate::components::{
    button_danger_ghost, button_primary, button_subtle, inset_group, mono_font, pill_badge,
    setting_row, toggle_switch,
};
use crate::state::NetPrismApp;
use crate::theme;
use gpui::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use netprism_core::{AppLocale, DnsStrategy};

pub fn render_dns_settings(app: &NetPrismApp, cx: &mut Context<NetPrismApp>) -> impl IntoElement {
    let hosts = app.config.dns.hosts.clone();
    let strategy = app.config.dns.strategy;

    div()
        .flex()
        .flex_col()
        .gap_4()
        // OS System Integration (Real 1-click CA + System Proxy)
        .child(inset_group(
            crate::i18n::t("系统级集成 (macOS / Windows)"),
            Some(crate::i18n::t("真实调用系统钥匙串与网络代理配置，无需手动敲命令行").into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("界面语言"),
                    Some(crate::i18n::locale_display_label(app.config.ui.locale).into()),
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_1p5()
                        .children(AppLocale::all().into_iter().map(|loc| {
                            let active = app.config.ui.locale == loc;
                            div()
                                .id(SharedString::from(format!("dns-lang-{}", loc.code())))
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(if active {
                                    theme::tint_blue()
                                } else {
                                    theme::bg_pill()
                                })
                                .border_1()
                                .border_color(if active {
                                    theme::sys_blue()
                                } else {
                                    theme::border_hairline()
                                })
                                .text_xs()
                                .text_color(if active {
                                    theme::sys_blue()
                                } else {
                                    theme::text_primary()
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.set_locale(loc, cx);
                                }))
                                .child(loc.short_badge())
                        })),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("一键切换系统代理"),
                    Some(
                        crate::i18n::t1("自动识别当前活跃网卡并设置 HTTP/HTTPS/SOCKS → 127.0.0.1:{0}", &(app.config.mixed_port))
                        .into(),
                    ),
                    toggle_switch(
                        "sw-os-sysproxy",
                        app.system_proxy_applied,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_system_proxy_os();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("Root CA 根证书信任"),
                    Some(app.ca_cert_preview().into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(pill_badge(
                            if app.ca_trusted {
                                crate::i18n::t("已受信任")
                            } else {
                                crate::i18n::t("未信任")
                            },
                            if app.ca_trusted {
                                theme::sys_green()
                            } else {
                                theme::sys_amber()
                            },
                            if app.ca_trusted {
                                theme::tint_green()
                            } else {
                                theme::tint_amber()
                            },
                        ))
                        .child(button_primary(
                            "btn-install-ca",
                            crate::i18n::t("一键安装信任"),
                            cx.listener(|this, _, _, cx| {
                                this.install_ca_cert();
                                cx.notify();
                            }),
                        ))
                        .child(button_subtle(
                            "btn-copy-ca-settings",
                            crate::i18n::t("复制命令"),
                            cx.listener(|this, _, _, cx| {
                                this.copy_ca_command(cx);
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("增强模式 Helper 守护进程 (TUN 免密)"),
                    Some(crate::i18n::t("安装 com.netprism.daemon LaunchDaemon 后，开启 TUN 模式无需每次输管理员密码").into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(pill_badge(
                            if app.daemon_installed {
                                crate::i18n::t("已安装")
                            } else {
                                crate::i18n::t("未安装")
                            },
                            if app.daemon_installed {
                                theme::sys_green()
                            } else {
                                theme::text_tertiary()
                            },
                            if app.daemon_installed {
                                theme::tint_green()
                            } else {
                                theme::bg_pill()
                            },
                        ))
                        .child(button_primary(
                            "btn-install-daemon",
                            if app.daemon_installed {
                                crate::i18n::t("重新安装")
                            } else {
                                crate::i18n::t("一键安装 Helper")
                            },
                            cx.listener(|this, _, _, cx| {
                                this.install_daemon_helper();
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("开机自动启动 (Launch at Login)"),
                    Some(crate::i18n::t("macOS 写入 LaunchAgents · Windows 写入 HKCU Run 注册表项").into()),
                    toggle_switch(
                        "sw-launch-login",
                        app.launch_at_login,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_launch_at_login();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("切换节点 / 模式自动断开旧连接"),
                    Some(crate::i18n::t("确保切换节点后出口 IP 与流量立即切换，避免长连接继续走旧节点").into()),
                    toggle_switch(
                        "sw-auto-close-on-switch",
                        app.config.auto_close_connections_on_switch,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_auto_close_connections_on_switch();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("统一延迟测试 (Unified Delay)"),
                    Some(crate::i18n::t("类似 Clash/Mihomo：剔除首次握手开销，测量复用连接真实 RTT").into()),
                    toggle_switch(
                        "sw-unified-delay",
                        app.config.unified_delay,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_unified_delay();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("顶部菜单栏显示实时网速"),
                    Some(crate::i18n::t("默认关闭保持图标简洁；开启后采用固定等宽数字显示，0B 时不闪烁不跳动").into()),
                    toggle_switch(
                        "sw-show-menubar-speed",
                        app.config.ui.show_menubar_speed,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_show_menubar_speed();
                            cx.notify();
                        }),
                    ),
                    false,
                )),
        ))
        // Profile Backup, Export & Surge .conf Migration
        .child(inset_group(
            crate::i18n::t("配置备份与迁移 (Profiles / Surge .conf)"),
            Some(crate::i18n::t("一键导出 JSON 完整配置、兼容 Surge 的 .conf，或导入本地配置文件").into()),
            div()
                .px_3p5()
                .py_3()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(button_primary(
                    "btn-export-json",
                    crate::i18n::t("导出 JSON 备份"),
                    cx.listener(|this, _, _, cx| {
                        this.export_profile_json(cx);
                        cx.notify();
                    }),
                ))
                .child(button_subtle(
                    "btn-export-surge",
                    crate::i18n::t("导出 Surge .conf"),
                    cx.listener(|this, _, _, cx| {
                        this.export_profile_surge_conf(cx);
                        cx.notify();
                    }),
                ))
                .child(button_subtle(
                    "btn-import-json",
                    crate::i18n::t("导入 JSON / .conf"),
                    cx.listener(|this, _, _, cx| {
                        this.import_profile_json(cx);
                        cx.notify();
                    }),
                ))
                .child(button_subtle(
                    "btn-dup-profile",
                    crate::i18n::t("复制当前 Profile"),
                    cx.listener(|this, _, _, cx| {
                        this.duplicate_active_profile();
                        cx.notify();
                    }),
                )),
        ))
        // Zero-Friction TUN & Anti-Deadlock Protection (Termius / SSH / Docker / Tailscale)
        .child(inset_group(
            crate::i18n::t("零坑 TUN 增强模式与防死锁保护"),
            Some(crate::i18n::t("彻底解决开 TUN 后 Termius SSH / MySQL / Redis 死锁，以及 Docker / Tailscale / AirDrop 断网").into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("服务端先发包协议免 Sniff 死锁"),
                    Some(crate::i18n::t("自动豁免 SSH(22) / MySQL / PostgreSQL / Redis / SMTP / RDP 及 Termius、TablePlus 阻塞式嗅探").into()),
                    toggle_switch(
                        "sw-tun-bypass-sniff",
                        app.config.tun.bypass_sniff_server_first,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_tun_bypass_sniff();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("私有网段直连与路由排除 (route_exclude_address)"),
                    Some(crate::i18n::t("保护 LAN / Docker / OrbStack / Tailscale(100.64.0.0/10) / AirDrop 不被代理劫持").into()),
                    toggle_switch(
                        "sw-tun-private-direct",
                        app.config.tun.direct_private_ip,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_tun_private_direct();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("Strict Route 严格路由"),
                    Some(crate::i18n::t("默认关闭（推荐），避免破坏 macOS 沙盒 App、公司 VPN 或多网卡共存").into()),
                    toggle_switch(
                        "sw-tun-strict-route",
                        app.config.tun.strict_route,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_tun_strict_route();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("TUN 协议栈与 MTU"),
                    Some(crate::i18n::t2("当前: {0} · MTU {1}", &(app.config.tun.stack), &(app.config.tun.mtu)).into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .children(["mixed", "system", "gvisor"].into_iter().map(|st| {
                            let active = app.config.tun.stack == st;
                            if active {
                                button_primary(
                                    SharedString::from(format!("tun-stk-{}", st)),
                                    st,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_tun_stack(st);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            } else {
                                button_subtle(
                                    SharedString::from(format!("tun-stk-{}", st)),
                                    st,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_tun_stack(st);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            }
                        }))
                        .children([9000u32, 1500, 1400, 1280].into_iter().map(|m| {
                            let active = app.config.tun.mtu == m;
                            let lbl = m.to_string();
                            if active {
                                button_primary(
                                    SharedString::from(format!("tun-mtu-{}", m)),
                                    lbl,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_tun_mtu(m);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            } else {
                                button_subtle(
                                    SharedString::from(format!("tun-mtu-{}", m)),
                                    lbl,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_tun_mtu(m);
                                        cx.notify();
                                    }),
                                )
                                .into_any_element()
                            }
                        })),
                    true,
                ))
                .child(
                    div()
                        .p_3p5()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .child(div().flex_1().child(app.tun_exclude_input.clone()))
                                .child(div().w(px(260.0)).child(app.tun_bypass_ports_input.clone()))
                                .child(button_primary(
                                    "btn-save-tun-protect",
                                    crate::i18n::t("保存保护列表"),
                                    cx.listener(|this, _, _, cx| {
                                        this.save_tun_protection_lists(cx);
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_tertiary())
                                        .child(crate::i18n::t("如终端 curl / git / docker / cargo 需统一代理环境变量，可一键复制：")),
                                )
                                .child(button_subtle(
                                    "btn-copy-term-proxy-env",
                                    crate::i18n::t("复制终端 export 命令"),
                                    cx.listener(|this, _, _, cx| {
                                        this.copy_terminal_proxy_env(cx);
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        ))
        // Surge Ponte Remote Access & Gateway Mode
        .child(inset_group(
            crate::i18n::t("远程穿透 (Ponte) 与局域网网关 (Gateway)"),
            Some(crate::i18n::t("带 Token 鉴权的远程代理隧道 + 内核 IP 转发网关 + 在线设备发现").into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("NetPrism Ponte 远程穿透服务"),
                    Some(
                        crate::i18n::t1("监听 0.0.0.0:{0} · Header: X-NetPrism-Ponte-Token 或 Bearer Token · GET /ponte/health", &(app.config.ponte_port))
                        .into(),
                    ),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(170.0)).child(app.ponte_token_input.clone()))
                        .child(button_subtle(
                            "btn-save-ponte-tok",
                            crate::i18n::t("保存"),
                            cx.listener(|this, _, _, cx| {
                                this.save_ponte_token(cx);
                                cx.notify();
                            }),
                        ))
                        .child(toggle_switch(
                            "sw-ponte",
                            app.ponte_handle.is_some(),
                            cx.listener(|this, _, _, cx| {
                                this.toggle_ponte();
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("网关路由模式 (IPv4 Forwarding)"),
                    Some(crate::i18n::t("开启后局域网手机/游戏机可将本机 IP 设为默认网关，免装客户端透明代理").into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(pill_badge(
                            if app.gateway_enabled { crate::i18n::t("已开启") } else { crate::i18n::t("已关闭") },
                            if app.gateway_enabled {
                                theme::sys_green()
                            } else {
                                theme::text_tertiary()
                            },
                            if app.gateway_enabled {
                                theme::tint_green()
                            } else {
                                theme::bg_pill()
                            },
                        ))
                        .child(toggle_switch(
                            "sw-gateway",
                            app.gateway_enabled,
                            cx.listener(|this, _, _, cx| {
                                this.toggle_gateway_mode();
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(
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
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_secondary())
                                        .child(crate::i18n::t1("局域网在线设备 ({0})", &(app.lan_devices.len()))),
                                )
                                .child(button_subtle(
                                    "btn-refresh-lan",
                                    crate::i18n::t("扫描设备"),
                                    cx.listener(|this, _, _, cx| {
                                        this.refresh_lan_devices();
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
                                .children(app.lan_devices.iter().take(12).map(|d| {
                                    div()
                                        .px_2()
                                        .py_1()
                                        .rounded_md()
                                        .bg(theme::bg_input())
                                        .border_1()
                                        .border_color(theme::border_hairline())
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_secondary())
                                        .child(format!("{} ({})", d.ip, d.mac))
                                })),
                        ),
                ),
        ))
        // Network Diagnostics (Surge Diagnostics parity)
        .child(inset_group(
            crate::i18n::t("网络诊断工具 (DNS / TCP / Ping)"),
            Some(crate::i18n::t("快速排查域名解析延迟、直连端口连通性与 ICMP 丢包").into()),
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
                        .child(div().flex_1().child(app.diag_host_input.clone()))
                        .child(button_primary(
                            "btn-run-diag",
                            if app.diag_running { crate::i18n::t("诊断中...") } else { crate::i18n::t("开始诊断") },
                            cx.listener(|this, _, _, cx| {
                                this.run_diagnostics(cx);
                                cx.notify();
                            }),
                        )),
                )
                .child(if app.diag_output.is_empty() {
                    div().into_any_element()
                } else {
                    div()
                        .p_2p5()
                        .rounded_md()
                        .bg(theme::bg_input())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .font_family(mono_font())
                        .text_xs()
                        .text_color(theme::sys_teal())
                        .child(app.diag_output.clone())
                        .into_any_element()
                }),
        ))
        // DNS Servers
        .child(inset_group(
            crate::i18n::t("DNS 服务器与分流策略"),
            Some(crate::i18n::t("支持 DoH (https://) / DoT (tls://) / UDP IP").into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("国内 DNS (Local)"),
                    Some(crate::i18n::t("代理服务器域名始终通过本机系统 DNS 解析（保障花云等智能调度专线准确命中本地入口）；此处控制国内直连域名解析").into()),
                    div()
                        .flex()
                        .flex_col()
                        .items_end()
                        .gap_1p5()
                        .child(div().w(px(280.0)).child(app.dns_local_input.clone()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap_1()
                                .children(
                                    [
                                        ("dns-p-sys", crate::i18n::t("系统 DNS (推荐)"), "local"),
                                        ("dns-p-txdot", crate::i18n::t("腾讯 DoT"), "tls://119.29.29.29"),
                                        ("dns-p-alidot", crate::i18n::t("阿里 DoT"), "tls://223.5.5.5"),
                                        ("dns-p-alidoh", crate::i18n::t("阿里 DoH"), "https://223.5.5.5/dns-query"),
                                        ("dns-p-ali", "223.5.5.5", "223.5.5.5"),
                                    ]
                                    .into_iter()
                                    .map(|(id, lbl, val)| {
                                        button_subtle(
                                            id,
                                            lbl,
                                            cx.listener(move |this, _, _, cx| {
                                                this.dns_local_input
                                                    .update(cx, |tf, cx| tf.set_value(val, cx));
                                                this.save_dns_fields(cx);
                                                cx.notify();
                                            }),
                                        )
                                    }),
                                ),
                        ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("远程 DNS (Remote)"),
                    Some(crate::i18n::t("代理域名通过出站节点加密解析，防污染").into()),
                    div().w(px(280.0)).child(app.dns_remote_input.clone()),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("备用 DNS (Fallback)"),
                    Some(crate::i18n::t("远程解析失败时兜底").into()),
                    div().w(px(280.0)).child(app.dns_fallback_input.clone()),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("IP 解析策略"),
                    None,
                    div()
                        .p(px(3.0))
                        .rounded_lg()
                        .bg(theme::bg_segmented_track())
                        .border_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .gap_1()
                        .children(DnsStrategy::all().into_iter().map(|st| {
                            let active = strategy == st;
                            div()
                                .id(SharedString::from(format!("dns-st-{}", st.as_singbox_str())))
                                .px_2p5()
                                .py_1()
                                .rounded_md()
                                .bg(if active {
                                    theme::bg_segmented_active()
                                } else {
                                    theme::bg_segmented_track()
                                })
                                .text_xs()
                                .text_color(if active {
                                    theme::text_primary()
                                } else {
                                    theme::text_secondary()
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.set_dns_strategy(st);
                                    cx.notify();
                                }))
                                .child(st.label())
                        })),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("国内外 DNS 分流"),
                    Some(crate::i18n::t("GeoSite:cn 自动走本地 DNS，其余走远程/Fake-IP").into()),
                    toggle_switch(
                        "sw-bypass-cn-dns",
                        app.config.dns.bypass_cn_dns,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_bypass_cn_dns();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(
                    div()
                        .px_3p5()
                        .py_2p5()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap_2()
                        .child(if app.confirm_reset_clean {
                            button_danger_ghost(
                                "btn-reset-clean-confirm",
                                crate::i18n::t("确认清空并重置"),
                                cx.listener(|this, _, _, cx| {
                                    this.confirm_reset_clean = false;
                                    this.reset_to_clean_config(cx);
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        } else {
                            button_subtle(
                                "btn-reset-clean",
                                crate::i18n::t("重置纯净配置"),
                                cx.listener(|this, _, _, cx| {
                                    this.confirm_reset_clean = true;
                                    this.push_toast(
                                        crate::state::ToastLevel::Warn,
                                        crate::i18n::t("再次点击「确认清空并重置」以恢复纯净默认配置"),
                                    );
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        })
                        .child(button_primary(
                            "btn-save-dns",
                            crate::i18n::t("保存并应用 DNS 配置"),
                            cx.listener(|this, _, _, cx| {
                                this.save_dns_fields(cx);
                                cx.notify();
                            }),
                        )),
                ),
        ))
        // Fake-IP
        .child(inset_group(
            crate::i18n::t("Fake-IP 虚拟解析"),
            Some(crate::i18n::t("零 DNS 等待延迟，显著提升浏览器与游戏连接响应速度").into()),
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("启用 Fake-IP"),
                    Some(crate::i18n::t("跳过列表中的本地域名自动走真实 DNS").into()),
                    toggle_switch(
                        "sw-dns-fakeip",
                        app.config.dns.fake_ip_enabled,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_fake_ip();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("Fake-IP IPv4 网段"),
                    Some(crate::i18n::t("默认 198.18.0.0/15（RFC 2544 保留网段）").into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(210.0)).child(app.dns_fakeip_range_input.clone()))
                        .child(button_subtle(
                            "btn-save-fakeip",
                            crate::i18n::t("保存"),
                            cx.listener(|this, _, _, cx| {
                                this.save_dns_fields(cx);
                                cx.notify();
                            }),
                        )),
                    false,
                )),
        ))
        // Custom Hosts
        .child(inset_group(
            crate::i18n::t1("自定义 Hosts ({0})", &(hosts.len())),
            Some(crate::i18n::t("本地开发与测试域名直绑，立即编译进 sing-box DNS predefined").into()),
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .p_3()
                        .border_b_1()
                        .border_color(theme::border_hairline())
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(div().flex_1().child(app.host_domain_input.clone()))
                        .child(div().w(px(180.0)).child(app.host_ip_input.clone()))
                        .child(button_primary(
                            "btn-add-host",
                            crate::i18n::t("+ 添加"),
                            cx.listener(|this, _, _, cx| {
                                this.add_host_entry(cx);
                                cx.notify();
                            }),
                        )),
                )
                .children(hosts.into_iter().enumerate().map(|(i, h)| {
                    let hid_sw = h.id.clone();
                    let hid_del = h.id.clone();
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
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_3()
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::text_primary())
                                        .child(h.domain),
                                )
                                .child(
                                    div()
                                        .font_family(mono_font())
                                        .text_xs()
                                        .text_color(theme::sys_teal())
                                        .child(format!("→ {}", h.ip)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(toggle_switch(
                                    SharedString::from(format!("host-sw-{}", h.id)),
                                    h.enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_host_entry(&hid_sw);
                                        cx.notify();
                                    }),
                                ))
                                .child(button_danger_ghost(
                                    SharedString::from(format!("host-del-{}", h.id)),
                                    crate::i18n::t("删除"),
                                    cx.listener(move |this, _, _, cx| {
                                        this.delete_host_entry(&hid_del);
                                        cx.notify();
                                    }),
                                )),
                        )
                })),
        ))
        // Core & MITM settings
        .child(inset_group(
            crate::i18n::t("MITM 与端口设置"),
            None,
            div()
                .flex()
                .flex_col()
                .child(setting_row(
                    crate::i18n::t("HTTP/3 (QUIC) 自动降级"),
                    Some(crate::i18n::t("仅对开启抓包的应用阻断 UDP 443，不影响游戏 UDP").into()),
                    toggle_switch(
                        "sw-quic-down",
                        app.config.mitm.quic_downgrade,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_quic_downgrade();
                            cx.notify();
                        }),
                    ),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("局域网共享 (Allow LAN · 手机/主机代理抓包)"),
                    Some(
                        crate::i18n::tf(
                            "代理地址: {0}:{1}  ·  手机下载 CA: http://{2}:{3}/netprism-ca.crt",
                            &[
                                app.lan_ip.as_deref().unwrap_or(crate::i18n::t("<本机局域网IP>")),
                                &app.config.mixed_port.to_string(),
                                app.lan_ip.as_deref().unwrap_or("<LAN_IP>"),
                                &app.config.mitm.listen_port.to_string(),
                            ],
                        )
                        .into(),
                    ),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(button_subtle(
                            "btn-copy-lan-ca",
                            crate::i18n::t("复制 CA 下载链接"),
                            cx.listener(|this, _, _, cx| {
                                let url = format!(
                                    "http://{}:{}/netprism-ca.crt",
                                    this.lan_ip.as_deref().unwrap_or("127.0.0.1"),
                                    this.config.mitm.listen_port
                                );
                                this.copy_text(url, crate::i18n::t("手机 CA 下载链接"), cx);
                                cx.notify();
                            }),
                        ))
                        .child(toggle_switch(
                            "sw-allow-lan",
                            app.config.allow_lan,
                            cx.listener(|this, _, _, cx| {
                                this.toggle_allow_lan();
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(setting_row(
                    crate::i18n::t("MITM 域名规则 (Hostname / TLS 透传)"),
                    Some(crate::i18n::t("逗号分隔；负规则如 -*.apple.com 自动零干扰 TLS 透传").into()),
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(260.0)).child(app.mitm_hostnames_input.clone()))
                        .child(button_subtle(
                            "btn-save-hostnames",
                            crate::i18n::t("保存"),
                            cx.listener(|this, _, _, cx| {
                                this.save_mitm_hostnames(cx);
                                cx.notify();
                            }),
                        )),
                    true,
                ))
                .child(
                    div()
                        .p_3p5()
                        .flex()
                        .flex_col()
                        .gap_2p5()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme::text_secondary())
                                .child(crate::i18n::t("核心端口与系统代理绕过域名（避免端口冲突，保存后立即生效）")),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(div().text_xs().text_color(theme::text_tertiary()).child(crate::i18n::t("Mixed 端口")))
                                        .child(app.port_mixed_input.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(div().text_xs().text_color(theme::text_tertiary()).child(crate::i18n::t("MITM 端口")))
                                        .child(app.port_mitm_input.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(div().text_xs().text_color(theme::text_tertiary()).child("Egress SOCKS5"))
                                        .child(app.port_egress_input.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(div().text_xs().text_color(theme::text_tertiary()).child("Clash API"))
                                        .child(app.port_clash_input.clone()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().child(app.sys_bypass_input.clone()))
                                .child(button_primary(
                                    "btn-save-ports-bypass",
                                    crate::i18n::t("保存端口与绕过"),
                                    cx.listener(|this, _, _, cx| {
                                        this.save_ports_and_bypass(cx);
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        ))
}
