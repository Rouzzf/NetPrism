use netprism_core::{
    AccentColor, AppLocale, InboundMode, PolicyGroupKind, ProxyMode, ResolvedLocale, RuleKind,
    ThemePreset, UiFontStyle,
};
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

static ACTIVE_LOCALE: AtomicU8 = AtomicU8::new(0);

static CATALOG_ZH_TW: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
static CATALOG_EN_US: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
static CATALOG_JA_JP: OnceLock<HashMap<String, &'static str>> = OnceLock::new();

const RAW_ZH_TW: &str = include_str!("../locales/zh-TW.json");
const RAW_EN_US: &str = include_str!("../locales/en-US.json");
const RAW_JA_JP: &str = include_str!("../locales/ja-JP.json");

fn load_catalog(raw: &str) -> HashMap<String, &'static str> {
    let parsed: HashMap<String, String> =
        serde_json::from_str(raw).unwrap_or_default();
    let mut map = HashMap::with_capacity(parsed.len());
    for (k, v) in parsed {
        let leaked: &'static str = Box::leak(v.into_boxed_str());
        map.insert(k, leaked);
    }
    map
}

fn catalog_for(loc: ResolvedLocale) -> Option<&'static HashMap<String, &'static str>> {
    match loc {
        ResolvedLocale::ZhCn => None,
        ResolvedLocale::ZhTw => Some(CATALOG_ZH_TW.get_or_init(|| load_catalog(RAW_ZH_TW))),
        ResolvedLocale::EnUs => Some(CATALOG_EN_US.get_or_init(|| load_catalog(RAW_EN_US))),
        ResolvedLocale::JaJp => Some(CATALOG_JA_JP.get_or_init(|| load_catalog(RAW_JA_JP))),
    }
}

pub fn set_locale(locale: AppLocale) {
    let resolved = locale.resolve();
    ACTIVE_LOCALE.store(resolved.to_u8(), Ordering::SeqCst);
}

pub fn current_locale() -> ResolvedLocale {
    ResolvedLocale::from_u8(ACTIVE_LOCALE.load(Ordering::Relaxed))
}

/// Zero-allocation lookup for static Chinese source strings.
pub fn t(zh: &'static str) -> &'static str {
    let loc = current_locale();
    if let Some(cat) = catalog_for(loc) {
        if let Some(&val) = cat.get(zh) {
            return val;
        }
    }
    zh
}

/// Lookup for owned/dynamic UI chrome strings (placeholders, button labels, banners, toasts).
/// Unknown user-entered strings (e.g., node tags, hostnames) pass through unmodified.
pub fn tr(zh: &str) -> String {
    let loc = current_locale();
    if let Some(cat) = catalog_for(loc) {
        if let Some(&val) = cat.get(zh) {
            return val.to_string();
        }
    }
    zh.to_string()
}

/// Translates a template containing `{0}`, `{1}`, ... and substitutes arguments.
pub fn tf(template: &'static str, args: &[&str]) -> String {
    let mut out = t(template).to_string();
    for (idx, arg) in args.iter().enumerate() {
        let needle = format!("{{{}}}", idx);
        out = out.replace(&needle, arg);
    }
    out
}

pub fn t1(template: &'static str, a0: &dyn Display) -> String {
    let s0 = a0.to_string();
    tf(template, &[&s0])
}

pub fn t2(template: &'static str, a0: &dyn Display, a1: &dyn Display) -> String {
    let s0 = a0.to_string();
    let s1 = a1.to_string();
    tf(template, &[&s0, &s1])
}

pub fn t3(
    template: &'static str,
    a0: &dyn Display,
    a1: &dyn Display,
    a2: &dyn Display,
) -> String {
    let s0 = a0.to_string();
    let s1 = a1.to_string();
    let s2 = a2.to_string();
    tf(template, &[&s0, &s1, &s2])
}

pub fn proxy_mode_label(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::Rule => t("规则分流"),
        ProxyMode::Global => t("全局代理"),
        ProxyMode::Direct => t("直接连接"),
    }
}

pub fn inbound_mode_label(mode: InboundMode) -> &'static str {
    match mode {
        InboundMode::Tun => t("增强模式 (TUN)"),
        InboundMode::SystemProxy => t("系统代理"),
        InboundMode::Mixed => t("混合模式"),
    }
}

pub fn theme_preset_label(preset: ThemePreset) -> &'static str {
    match preset {
        ThemePreset::SurgeCarbon => t("Surge 碳灰"),
        ThemePreset::SurgeLight => t("Surge 白瓷"),
        ThemePreset::ComicPop => t("漫画波普"),
        ThemePreset::SakuraAnime => t("樱花物语"),
        ThemePreset::CyberMatrix => t("赛博霓虹"),
    }
}

pub fn theme_preset_subtitle(preset: ThemePreset) -> &'static str {
    match preset {
        ThemePreset::SurgeCarbon => t("克制中性碳灰 · 经典极客"),
        ThemePreset::SurgeLight => t("通透纯白陶瓷 · 日间清爽"),
        ThemePreset::ComicPop => t("日系卡通粗描边 · 活泼撞色"),
        ThemePreset::SakuraAnime => t("梦幻粉紫毛玻璃 · 二次元"),
        ThemePreset::CyberMatrix => t("暗夜霓虹青粉 · 未来感"),
    }
}

pub fn accent_color_label(acc: AccentColor) -> &'static str {
    match acc {
        AccentColor::ThemeDefault => t("跟随主题"),
        AccentColor::ElectricBlue => t("电光蓝"),
        AccentColor::GeekCyan => t("极客青"),
        AccentColor::Emerald => t("翡翠绿"),
        AccentColor::SakuraPink => t("樱花粉"),
        AccentColor::SunsetOrange => t("日落橙"),
        AccentColor::Amethyst => t("紫水晶"),
    }
}

pub fn font_style_label(style: UiFontStyle) -> &'static str {
    match style {
        UiFontStyle::System => t("系统优雅"),
        UiFontStyle::Rounded => t("圆润卡通"),
        UiFontStyle::Mono => t("极客等宽"),
    }
}

#[allow(dead_code)]
pub fn policy_group_kind_label(kind: PolicyGroupKind) -> &'static str {
    match kind {
        PolicyGroupKind::Select => t("手动选择"),
        PolicyGroupKind::UrlTest => t("自动测速"),
        PolicyGroupKind::Fallback => t("故障转移"),
    }
}

#[allow(dead_code)]
pub fn rule_kind_label(kind: RuleKind) -> &'static str {
    match kind {
        RuleKind::Domain => "DOMAIN",
        RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
        RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
        RuleKind::IpCidr => "IP-CIDR",
        RuleKind::Port => "DST-PORT",
        RuleKind::ProcessName => "PROCESS-NAME",
        RuleKind::RuleSet => "RULE-SET",
        RuleKind::GeoSite => "GEOSITE",
        RuleKind::GeoIp => "GEOIP",
    }
}

pub fn locale_display_label(loc: AppLocale) -> &'static str {
    match loc {
        AppLocale::Auto => t("跟随系统 (Auto)"),
        AppLocale::ZhCn => "简体中文",
        AppLocale::ZhTw => "繁體中文",
        AppLocale::EnUs => "English",
        AppLocale::JaJp => "日本語",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(rel) = s[i + 1..].find('}') {
                    let inner = &s[i + 1..i + 1 + rel];
                    if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                        set.insert(format!("{{{}}}", inner));
                    }
                    i += rel + 2;
                    continue;
                }
            }
            i += 1;
        }
        set
    }

    #[test]
    fn catalogs_parse_and_have_100_percent_key_parity() {
        let zh_tw: HashMap<String, String> =
            serde_json::from_str(RAW_ZH_TW).expect("zh-TW.json must be valid JSON");
        let en_us: HashMap<String, String> =
            serde_json::from_str(RAW_EN_US).expect("en-US.json must be valid JSON");
        let ja_jp: HashMap<String, String> =
            serde_json::from_str(RAW_JA_JP).expect("ja-JP.json must be valid JSON");

        assert!(!en_us.is_empty(), "en-US catalog must not be empty");
        let k_en: BTreeSet<&String> = en_us.keys().collect();
        let k_tw: BTreeSet<&String> = zh_tw.keys().collect();
        let k_ja: BTreeSet<&String> = ja_jp.keys().collect();

        assert_eq!(k_en, k_tw, "zh-TW.json keys must exactly match en-US.json");
        assert_eq!(k_en, k_ja, "ja-JP.json keys must exactly match en-US.json");

        for (name, map) in [("zh-TW", &zh_tw), ("en-US", &en_us), ("ja-JP", &ja_jp)] {
            for (k, v) in map {
                assert!(!v.trim().is_empty(), "{} has empty value for {:?}", name, k);
                assert_eq!(
                    extract_placeholders(k),
                    extract_placeholders(v),
                    "{} placeholder mismatch for key {:?} -> {:?}",
                    name,
                    k,
                    v
                );
            }
        }
    }

    #[test]
    fn switches_locale_and_preserves_unknown_user_data() {
        set_locale(AppLocale::ZhCn);
        assert_eq!(t("概览"), "概览");
        assert_eq!(tr("HK-IEPL-01"), "HK-IEPL-01");

        set_locale(AppLocale::EnUs);
        assert_eq!(t("概览"), "Overview");
        assert_eq!(tr("HK-IEPL-01"), "HK-IEPL-01");

        set_locale(AppLocale::ZhTw);
        assert_eq!(t("概览"), "總覽");

        set_locale(AppLocale::JaJp);
        assert_eq!(t("概览"), "概要");

        // Restore default for other tests.
        set_locale(AppLocale::ZhCn);
    }
}
