use gpui::{Rgba, rgb, rgba};
use netprism_core::{AccentColor, ProxyProtocol, ThemePreset, UiConfig, UiFontStyle};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

static ACTIVE_PRESET: AtomicU8 = AtomicU8::new(0);
static ACCENT_OVERRIDE: AtomicU8 = AtomicU8::new(0);
static FONT_STYLE: AtomicU8 = AtomicU8::new(0);
static WALLPAPER_OPACITY: AtomicU8 = AtomicU8::new(42);
static CARD_GLASS_OPACITY: AtomicU8 = AtomicU8::new(84);
static HAS_WALLPAPER: AtomicBool = AtomicBool::new(false);

fn preset_to_u8(p: ThemePreset) -> u8 {
    match p {
        ThemePreset::SurgeCarbon => 0,
        ThemePreset::SurgeLight => 1,
        ThemePreset::ComicPop => 2,
        ThemePreset::SakuraAnime => 3,
        ThemePreset::CyberMatrix => 4,
    }
}

pub fn active_preset() -> ThemePreset {
    match ACTIVE_PRESET.load(Ordering::Relaxed) {
        1 => ThemePreset::SurgeLight,
        2 => ThemePreset::ComicPop,
        3 => ThemePreset::SakuraAnime,
        4 => ThemePreset::CyberMatrix,
        _ => ThemePreset::SurgeCarbon,
    }
}

#[allow(dead_code)]
pub fn set_light_theme(light: bool) {
    ACTIVE_PRESET.store(if light { 1 } else { 0 }, Ordering::Relaxed);
}

pub fn apply_ui_config(ui: &UiConfig, has_wallpaper: bool) {
    ACTIVE_PRESET.store(preset_to_u8(ui.theme_preset), Ordering::Relaxed);
    ACCENT_OVERRIDE.store(
        match ui.accent_color {
            AccentColor::ThemeDefault => 0,
            AccentColor::ElectricBlue => 1,
            AccentColor::GeekCyan => 2,
            AccentColor::Emerald => 3,
            AccentColor::SakuraPink => 4,
            AccentColor::SunsetOrange => 5,
            AccentColor::Amethyst => 6,
        },
        Ordering::Relaxed,
    );
    FONT_STYLE.store(
        match ui.font_style {
            UiFontStyle::System => 0,
            UiFontStyle::Rounded => 1,
            UiFontStyle::Mono => 2,
        },
        Ordering::Relaxed,
    );
    WALLPAPER_OPACITY.store(
        (ui.wallpaper_opacity.clamp(0.0, 1.0) * 100.0).round() as u8,
        Ordering::Relaxed,
    );
    CARD_GLASS_OPACITY.store(
        (ui.card_glass_opacity.clamp(0.50, 1.0) * 100.0).round() as u8,
        Ordering::Relaxed,
    );
    HAS_WALLPAPER.store(has_wallpaper, Ordering::Relaxed);
}

pub fn is_light_theme() -> bool {
    active_preset().is_light()
}

pub fn is_comic_mode() -> bool {
    active_preset().is_comic()
}

pub fn has_wallpaper() -> bool {
    HAS_WALLPAPER.load(Ordering::Relaxed)
}

pub fn ui_font() -> &'static str {
    match FONT_STYLE.load(Ordering::Relaxed) {
        1 => {
            if cfg!(target_os = "windows") {
                "Segoe UI"
            } else {
                "Hiragino Maru Gothic ProN"
            }
        }
        2 => {
            if cfg!(target_os = "windows") {
                "Consolas"
            } else {
                "Menlo"
            }
        }
        _ => {
            if cfg!(target_os = "windows") {
                "Microsoft YaHei UI"
            } else {
                "PingFang SC"
            }
        }
    }
}

/// Helper to blend a solid `0xRRGGBB` color with an explicit alpha byte (`0..=255`).
fn with_alpha(hex_rgb: u32, alpha: u8) -> Rgba {
    rgba(((hex_rgb & 0xffffff) << 8) | (alpha as u32))
}

fn card_alpha() -> u8 {
    if !has_wallpaper() {
        return 0xff;
    }
    let pct = CARD_GLASS_OPACITY.load(Ordering::Relaxed) as f32 / 100.0;
    (pct.clamp(0.55, 1.0) * 255.0).round() as u8
}

/// Translucent scrim painted over the wallpaper image so text stays ultra-crisp.
pub fn wallpaper_scrim() -> Rgba {
    let wp_pct = WALLPAPER_OPACITY.load(Ordering::Relaxed) as f32 / 100.0;
    let scrim_alpha = ((1.0 - wp_pct.clamp(0.05, 0.92)) * 255.0).round() as u8;
    let base = match active_preset() {
        ThemePreset::SurgeCarbon => 0x18181b,
        ThemePreset::SurgeLight => 0xf5f5f7,
        ThemePreset::ComicPop => 0xfff8ec,
        ThemePreset::SakuraAnime => 0xfff2f6,
        ThemePreset::CyberMatrix => 0x090b14,
    };
    with_alpha(base, scrim_alpha)
}

pub fn comic_ink() -> Rgba {
    rgb(0x1b192e)
}

pub fn bg_window() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x1c1c1e),
        ThemePreset::SurgeLight => rgb(0xf5f5f7),
        ThemePreset::ComicPop => rgb(0xfff5e4),
        ThemePreset::SakuraAnime => rgb(0xfff0f5),
        ThemePreset::CyberMatrix => rgb(0x0b0d17),
    }
}

pub fn bg_sidebar() -> Rgba {
    let a = if has_wallpaper() { 0xbc } else { 0xd8 };
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x1e1e22, a),
        ThemePreset::SurgeLight => with_alpha(0xebebf0, a),
        ThemePreset::ComicPop => with_alpha(0xffe9c7, if has_wallpaper() { 0xd2 } else { 0xf4 }),
        ThemePreset::SakuraAnime => with_alpha(0xfce1ec, a),
        ThemePreset::CyberMatrix => with_alpha(0x0e1120, a),
    }
}

pub fn bg_popover() -> Rgba {
    let a = if has_wallpaper() { 0xd2 } else { 0xe8 };
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x1e1e22, a),
        ThemePreset::SurgeLight => with_alpha(0xf8f8fb, a),
        ThemePreset::ComicPop => with_alpha(0xfff9ee, 0xf2),
        ThemePreset::SakuraAnime => with_alpha(0xfff4f8, a),
        ThemePreset::CyberMatrix => with_alpha(0x101426, a),
    }
}

pub fn bg_topbar() -> Rgba {
    if has_wallpaper() {
        return match active_preset() {
            ThemePreset::SurgeCarbon => with_alpha(0x1c1c1e, 0x80),
            ThemePreset::SurgeLight => with_alpha(0xf5f5f7, 0x88),
            ThemePreset::ComicPop => with_alpha(0xfff5e4, 0x99),
            ThemePreset::SakuraAnime => with_alpha(0xfff0f5, 0x88),
            ThemePreset::CyberMatrix => with_alpha(0x0b0d17, 0x88),
        };
    }
    bg_window()
}

pub fn bg_group() -> Rgba {
    let a = card_alpha();
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x262629, a),
        ThemePreset::SurgeLight => with_alpha(0xffffff, a),
        ThemePreset::ComicPop => with_alpha(0xfffdf8, a.max(0xd8)),
        ThemePreset::SakuraAnime => with_alpha(0xffffff, a),
        ThemePreset::CyberMatrix => with_alpha(0x14182b, a),
    }
}

#[allow(dead_code)]
pub fn bg_elevated() -> Rgba {
    let a = card_alpha();
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x2f2f34, a),
        ThemePreset::SurgeLight => with_alpha(0xffffff, a),
        ThemePreset::ComicPop => with_alpha(0xfff7e6, a),
        ThemePreset::SakuraAnime => with_alpha(0xfff7fa, a),
        ThemePreset::CyberMatrix => with_alpha(0x1b213a, a),
    }
}

pub fn bg_row_hover() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x36363c, 0xd0),
        ThemePreset::SurgeLight => with_alpha(0xeeeef4, 0xd8),
        ThemePreset::ComicPop => rgb(0xffe9bf),
        ThemePreset::SakuraAnime => rgb(0xfde2ec),
        ThemePreset::CyberMatrix => with_alpha(0x222947, 0xd8),
    }
}

pub fn bg_input() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x18181b, 0xde),
        ThemePreset::SurgeLight => with_alpha(0xf2f2f7, 0xe8),
        ThemePreset::ComicPop => rgb(0xffffff),
        ThemePreset::SakuraAnime => with_alpha(0xfff6fa, 0xec),
        ThemePreset::CyberMatrix => with_alpha(0x0c0f1d, 0xe6),
    }
}

pub fn bg_pill() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x333338, 0xdc),
        ThemePreset::SurgeLight => with_alpha(0xe8e8ed, 0xdc),
        ThemePreset::ComicPop => rgb(0xffe7ba),
        ThemePreset::SakuraAnime => rgb(0xf9d8e6),
        ThemePreset::CyberMatrix => with_alpha(0x1f2642, 0xe0),
    }
}

pub fn bg_pill_hover() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x414148),
        ThemePreset::SurgeLight => rgb(0xdadbe3),
        ThemePreset::ComicPop => rgb(0xffd78a),
        ThemePreset::SakuraAnime => rgb(0xf5c0d7),
        ThemePreset::CyberMatrix => rgb(0x2b345c),
    }
}

pub fn bg_switch_off() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x3d3d42),
        ThemePreset::SurgeLight => rgb(0xc8c8d0),
        ThemePreset::ComicPop => rgb(0xd4c3a3),
        ThemePreset::SakuraAnime => rgb(0xe7c4d3),
        ThemePreset::CyberMatrix => rgb(0x2c3252),
    }
}

pub fn bg_danger_hover() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon | ThemePreset::CyberMatrix => rgb(0x451e25),
        _ => rgb(0xfee2e2),
    }
}

pub fn bg_card_selected() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x1e2d42),
        ThemePreset::SurgeLight => rgb(0xe5f0ff),
        ThemePreset::ComicPop => rgb(0xdbeafe),
        ThemePreset::SakuraAnime => rgb(0xfce7f3),
        ThemePreset::CyberMatrix => rgb(0x132b40),
    }
}

#[allow(dead_code)]
pub fn bg_hero_green() -> Rgba {
    tint_green()
}

pub fn bg_segmented_track() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => with_alpha(0x141416, 0xdd),
        ThemePreset::SurgeLight => with_alpha(0xe5e5ea, 0xe0),
        ThemePreset::ComicPop => rgb(0xffe0b0),
        ThemePreset::SakuraAnime => rgb(0xf7d3e2),
        ThemePreset::CyberMatrix => with_alpha(0x090c18, 0xe6),
    }
}

pub fn bg_segmented_active() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x38383d),
        ThemePreset::SurgeLight => rgb(0xffffff),
        ThemePreset::ComicPop => rgb(0xfffdf8),
        ThemePreset::SakuraAnime => rgb(0xffffff),
        ThemePreset::CyberMatrix => rgb(0x222949),
    }
}

pub fn bg_nav_selected() -> Rgba {
    sys_blue()
}

pub fn border_hairline() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x3a3a3f),
        ThemePreset::SurgeLight => rgb(0xe0e0e6),
        ThemePreset::ComicPop => comic_ink(),
        ThemePreset::SakuraAnime => with_alpha(0xec95bb, 0x80),
        ThemePreset::CyberMatrix => with_alpha(0x00e5ff, 0x3b),
    }
}

pub fn border_subtle() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x303035),
        ThemePreset::SurgeLight => rgb(0xebebef),
        ThemePreset::ComicPop => with_alpha(0x1b192e, 0x30),
        ThemePreset::SakuraAnime => with_alpha(0xec95bb, 0x45),
        ThemePreset::CyberMatrix => with_alpha(0x00e5ff, 0x22),
    }
}

#[allow(dead_code)]
pub fn border_green_soft() -> Rgba {
    tile_border(sys_green())
}

pub fn border_focus() -> Rgba {
    sys_blue()
}

pub fn text_primary() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0xf5f5f7),
        ThemePreset::SurgeLight => rgb(0x1d1d1f),
        ThemePreset::ComicPop => rgb(0x1b192e),
        ThemePreset::SakuraAnime => rgb(0x3b1e34),
        ThemePreset::CyberMatrix => rgb(0xf0f6ff),
    }
}

pub fn text_secondary() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0xb0b0b6),
        ThemePreset::SurgeLight => rgb(0x56565c),
        ThemePreset::ComicPop => rgb(0x4b4363),
        ThemePreset::SakuraAnime => rgb(0x7c4868),
        ThemePreset::CyberMatrix => rgb(0x9fb0d6),
    }
}

pub fn text_tertiary() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x7f7f86),
        ThemePreset::SurgeLight => rgb(0x86868b),
        ThemePreset::ComicPop => rgb(0x746b8b),
        ThemePreset::SakuraAnime => rgb(0xa37490),
        ThemePreset::CyberMatrix => rgb(0x697ca8),
    }
}

/// High-contrast foreground color for text/icons rendered on top of `sys_blue()` accent fills.
pub fn text_on_accent() -> Rgba {
    match ACCENT_OVERRIDE.load(Ordering::Relaxed) {
        2 => rgb(0x062028),
        0 => match active_preset() {
            ThemePreset::CyberMatrix => rgb(0x090d1a),
            _ => rgb(0xffffff),
        },
        _ => rgb(0xffffff),
    }
}

// Expressive harmonious semantic colors tailored to each theme preset (plus optional accent override).
pub fn sys_blue() -> Rgba {
    match ACCENT_OVERRIDE.load(Ordering::Relaxed) {
        1 => rgb(0x0a84ff),
        2 => rgb(0x06b6d4),
        3 => rgb(0x10b981),
        4 => rgb(0xec4899),
        5 => rgb(0xf97316),
        6 => rgb(0x8b5cf6),
        _ => match active_preset() {
            ThemePreset::SurgeCarbon => rgb(0x0a84ff),
            ThemePreset::SurgeLight => rgb(0x007aff),
            ThemePreset::ComicPop => rgb(0x2563eb),
            ThemePreset::SakuraAnime => rgb(0xec4899),
            ThemePreset::CyberMatrix => rgb(0x00e5ff),
        },
    }
}

pub fn sys_blue_hover() -> Rgba {
    match ACCENT_OVERRIDE.load(Ordering::Relaxed) {
        1 => rgb(0x2491ff),
        2 => rgb(0x22d3ee),
        3 => rgb(0x34d399),
        4 => rgb(0xdb2777),
        5 => rgb(0xea580c),
        6 => rgb(0x7c3aed),
        _ => match active_preset() {
            ThemePreset::SurgeCarbon => rgb(0x2491ff),
            ThemePreset::SurgeLight => rgb(0x0066d6),
            ThemePreset::ComicPop => rgb(0x1d4ed8),
            ThemePreset::SakuraAnime => rgb(0xdb2777),
            ThemePreset::CyberMatrix => rgb(0x38ecff),
        },
    }
}

#[allow(dead_code)]
pub fn protocol_badge_colors(proto: ProxyProtocol) -> (Rgba, Rgba) {
    match proto {
        ProxyProtocol::Shadowsocks => (sys_green(), tint_green()),
        ProxyProtocol::Trojan => (sys_indigo(), tint_indigo()),
        ProxyProtocol::Vless => (sys_blue(), tint_blue()),
        ProxyProtocol::Vmess => (sys_teal(), tint_teal()),
        ProxyProtocol::Hysteria2 => (sys_amber(), tint_amber()),
        ProxyProtocol::Tuic => (sys_teal(), tint_teal()),
        ProxyProtocol::Direct => (sys_green(), tint_green()),
        ProxyProtocol::Block => (sys_red(), tint_red()),
        ProxyProtocol::Socks5 | ProxyProtocol::Http => (text_secondary(), bg_pill()),
        ProxyProtocol::WireGuard => (sys_green(), tint_green()),
        ProxyProtocol::Ssh => (sys_amber(), tint_amber()),
    }
}

/// Returns high-contrast ink (dark or white) for text/icons placed on a solid colored fill.
pub fn text_on_color(bg: Rgba) -> Rgba {
    let luma = 0.2126 * bg.r + 0.7152 * bg.g + 0.0722 * bg.b;
    if luma > 0.62 {
        rgb(0x0b1020)
    } else {
        rgb(0xffffff)
    }
}

pub fn sys_green() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x30d158),
        ThemePreset::SurgeLight => rgb(0x28cd41),
        ThemePreset::ComicPop => rgb(0x10b981),
        ThemePreset::SakuraAnime => rgb(0x14b8a6),
        ThemePreset::CyberMatrix => rgb(0x00f59b),
    }
}

pub fn sys_amber() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0xff9f0a),
        ThemePreset::SurgeLight => rgb(0xff9500),
        ThemePreset::ComicPop => rgb(0xff6b35),
        ThemePreset::SakuraAnime => rgb(0xf97316),
        ThemePreset::CyberMatrix => rgb(0xffbd2e),
    }
}

pub fn sys_red() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0xff453a),
        ThemePreset::SurgeLight => rgb(0xff3b30),
        ThemePreset::ComicPop => rgb(0xe11d48),
        ThemePreset::SakuraAnime => rgb(0xf43f5e),
        ThemePreset::CyberMatrix => rgb(0xff2e93),
    }
}

pub fn sys_indigo() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0xbf5af2),
        ThemePreset::SurgeLight => rgb(0xaf52de),
        ThemePreset::ComicPop => rgb(0x8b5cf6),
        ThemePreset::SakuraAnime => rgb(0xa855f7),
        ThemePreset::CyberMatrix => rgb(0xb56bff),
    }
}

pub fn sys_teal() -> Rgba {
    match active_preset() {
        ThemePreset::SurgeCarbon => rgb(0x64d2ff),
        ThemePreset::SurgeLight => rgb(0x32ade6),
        ThemePreset::ComicPop => rgb(0x06b6d4),
        ThemePreset::SakuraAnime => rgb(0x38bdf8),
        ThemePreset::CyberMatrix => rgb(0x52f2ff),
    }
}

fn tint_of(color: Rgba, light_alpha: u8, dark_alpha: u8) -> Rgba {
    let a = if is_light_theme() {
        light_alpha
    } else {
        dark_alpha
    };
    with_alpha((u32::from(color) >> 8) & 0xffffff, a)
}

pub fn tint_blue() -> Rgba {
    tint_of(sys_blue(), if is_comic_mode() { 0x2a } else { 0x1e }, 0x2c)
}

pub fn tint_green() -> Rgba {
    tint_of(sys_green(), if is_comic_mode() { 0x2c } else { 0x1e }, 0x28)
}

pub fn tint_amber() -> Rgba {
    tint_of(sys_amber(), if is_comic_mode() { 0x2e } else { 0x20 }, 0x28)
}

pub fn tint_red() -> Rgba {
    tint_of(sys_red(), if is_comic_mode() { 0x28 } else { 0x1e }, 0x28)
}

pub fn tint_indigo() -> Rgba {
    tint_of(sys_indigo(), if is_comic_mode() { 0x28 } else { 0x1e }, 0x2a)
}

pub fn tint_teal() -> Rgba {
    tint_of(sys_teal(), if is_comic_mode() { 0x2a } else { 0x1e }, 0x26)
}

pub fn tile_border(accent: Rgba) -> Rgba {
    if is_comic_mode() {
        return comic_ink();
    }
    rgba((u32::from(accent) & 0xffffff00) | if is_light_theme() { 0x50 } else { 0x60 })
}

// Wireshark-style subtle packet row background tints (adaptive to all 5 themes).
pub fn pkt_row_tcp() -> Rgba {
    if is_light_theme() { rgb(0xf0f6ff) } else { with_alpha(0x1f2a3a, 0xd8) }
}

pub fn pkt_row_udp() -> Rgba {
    if is_light_theme() { rgb(0xf0fbf4) } else { with_alpha(0x1b2b22, 0xd8) }
}

pub fn pkt_row_dns() -> Rgba {
    if is_light_theme() { rgb(0xfffbeb) } else { with_alpha(0x2f2818, 0xd8) }
}

pub fn pkt_row_tls() -> Rgba {
    if is_light_theme() { rgb(0xf5f2ff) } else { with_alpha(0x262038, 0xd8) }
}

pub fn pkt_row_quic() -> Rgba {
    if is_light_theme() { rgb(0xeefaff) } else { with_alpha(0x192b36, 0xd8) }
}

pub fn pkt_row_error() -> Rgba {
    if is_light_theme() { rgb(0xfff1f2) } else { with_alpha(0x3a1c22, 0xe0) }
}

#[allow(dead_code)]
pub fn soft_bg(hex: u32) -> Rgba {
    rgb(hex)
}
