use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    pub fn label(&self) -> &'static str {
        match self {
            ProxyMode::Rule => "规则分流",
            ProxyMode::Global => "全局代理",
            ProxyMode::Direct => "直接连接",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            ProxyMode::Rule => ProxyMode::Global,
            ProxyMode::Global => ProxyMode::Direct,
            ProxyMode::Direct => ProxyMode::Rule,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundMode {
    Tun,
    SystemProxy,
    Mixed,
}

impl InboundMode {
    pub fn label(&self) -> &'static str {
        match self {
            InboundMode::Tun => "增强模式 (TUN)",
            InboundMode::SystemProxy => "系统代理",
            InboundMode::Mixed => "混合模式",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Direct,
    Block,
    Shadowsocks,
    Trojan,
    Vless,
    Vmess,
    Hysteria2,
    Tuic,
    Socks5,
    Http,
    WireGuard,
    Ssh,
}

impl ProxyProtocol {
    pub fn supports_udp(&self) -> bool {
        matches!(
            self,
            ProxyProtocol::Direct
                | ProxyProtocol::Shadowsocks
                | ProxyProtocol::Trojan
                | ProxyProtocol::Vless
                | ProxyProtocol::Vmess
                | ProxyProtocol::Hysteria2
                | ProxyProtocol::Tuic
                | ProxyProtocol::Socks5
                | ProxyProtocol::WireGuard
        )
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            ProxyProtocol::Direct => "DIRECT",
            ProxyProtocol::Block => "BLOCK",
            ProxyProtocol::Shadowsocks => "SS",
            ProxyProtocol::Trojan => "TROJAN",
            ProxyProtocol::Vless => "VLESS",
            ProxyProtocol::Vmess => "VMESS",
            ProxyProtocol::Hysteria2 => "HY2",
            ProxyProtocol::Tuic => "TUIC",
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Http => "HTTP",
            ProxyProtocol::WireGuard => "WG",
            ProxyProtocol::Ssh => "SSH",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyNode {
    pub id: String,
    pub tag: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub password_or_uuid: String,
    #[serde(default)]
    pub method_or_flow: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub reality_public_key: Option<String>,
    #[serde(default)]
    pub reality_short_id: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub ws_host: Option<String>,
    #[serde(default)]
    pub grpc_service_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub wg_peer_public_key: Option<String>,
    #[serde(default)]
    pub wg_local_address: Option<String>,
    #[serde(default)]
    pub wg_mtu: Option<u16>,
    #[serde(default)]
    pub ssh_private_key: Option<String>,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    #[serde(default)]
    pub ws_max_early_data: Option<u32>,
    #[serde(default)]
    pub ws_early_data_header: Option<String>,
    #[serde(default)]
    pub udp_over_tcp: bool,
    #[serde(default)]
    pub hy2_up_mbps: Option<u32>,
    #[serde(default)]
    pub hy2_down_mbps: Option<u32>,
    #[serde(default)]
    pub tuic_congestion: Option<String>,
    #[serde(default)]
    pub ip_type: Option<String>,
    #[serde(default)]
    pub isp_org: Option<String>,
    #[serde(default)]
    pub exit_country: Option<String>,
}

fn default_true() -> bool {
    true
}

impl ProxyNode {
    pub fn direct() -> Self {
        Self {
            id: "builtin-direct".into(),
            tag: "DIRECT".into(),
            protocol: ProxyProtocol::Direct,
            server: String::new(),
            port: 0,
            password_or_uuid: String::new(),
            method_or_flow: String::new(),
            tls: false,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            udp: true,
            latency_ms: Some(1),
            skip_cert_verify: false,
            network: None,
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            alpn: Vec::new(),
            obfs: None,
            obfs_password: None,
            alter_id: 0,
            source_id: None,
            detour: None,
            wg_peer_public_key: None,
            wg_local_address: None,
            wg_mtu: None,
            ssh_private_key: None,
            plugin: None,
            plugin_opts: None,
            client_fingerprint: None,
            ws_max_early_data: None,
            ws_early_data_header: None,
            udp_over_tcp: false,
            hy2_up_mbps: None,
            hy2_down_mbps: None,
            tuic_congestion: None,
            ip_type: None,
            isp_org: None,
            exit_country: None,
        }
    }

    pub fn block() -> Self {
        Self {
            id: "builtin-block".into(),
            tag: "BLOCK".into(),
            protocol: ProxyProtocol::Block,
            server: String::new(),
            port: 0,
            password_or_uuid: String::new(),
            method_or_flow: String::new(),
            tls: false,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            udp: false,
            latency_ms: None,
            skip_cert_verify: false,
            network: None,
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            alpn: Vec::new(),
            obfs: None,
            obfs_password: None,
            alter_id: 0,
            source_id: None,
            detour: None,
            wg_peer_public_key: None,
            wg_local_address: None,
            wg_mtu: None,
            ssh_private_key: None,
            plugin: None,
            plugin_opts: None,
            client_fingerprint: None,
            ws_max_early_data: None,
            ws_early_data_header: None,
            udp_over_tcp: false,
            hy2_up_mbps: None,
            hy2_down_mbps: None,
            tuic_congestion: None,
            ip_type: None,
            isp_org: None,
            exit_country: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionInfo {
    pub code: &'static str,
    pub flag: &'static str,
    pub name_zh: &'static str,
    pub auto_tag: &'static str,
}

/// Infers node region, flag emoji, and dynamic auto-fastest outbound tag from its name.
pub fn infer_node_region(tag: &str) -> RegionInfo {
    let u = tag.to_ascii_uppercase();
    let has = |keys: &[&str]| keys.iter().any(|k| tag.contains(k) || u.contains(k));
    if has(&["香港", "HONG KONG", "HONGKONG", "🇭🇰"]) || u.contains("HK") || u.contains("HKT") {
        RegionInfo { code: "HK", flag: "🇭🇰", name_zh: "香港", auto_tag: "🇭🇰 香港 · 自动最快" }
    } else if has(&["台湾", "台灣", "TAIWAN", "HINET", "台北", "🇹🇼"]) || u.contains("TW") {
        RegionInfo { code: "TW", flag: "🇹🇼", name_zh: "台湾", auto_tag: "🇹🇼 台湾 · 自动最快" }
    } else if has(&["新加坡", "狮城", "SINGAPORE", "🇸🇬"]) || u.contains("SG") || u.contains("SGP") {
        RegionInfo { code: "SG", flag: "🇸🇬", name_zh: "新加坡", auto_tag: "🇸🇬 新加坡 · 自动最快" }
    } else if has(&["日本", "东京", "東京", "大阪", "JAPAN", "TOKYO", "OSAKA", "🇯🇵"]) || u.contains("JP") {
        RegionInfo { code: "JP", flag: "🇯🇵", name_zh: "日本", auto_tag: "🇯🇵 日本 · 自动最快" }
    } else if has(&["美国", "美國", "洛杉矶", "圣何塞", "纽约", "西雅图", "UNITED STATES", "🇺🇸", "USA", "LA ", "SJC", "LAX"]) || u.contains("US") {
        RegionInfo { code: "US", flag: "🇺🇸", name_zh: "美国", auto_tag: "🇺🇸 美国 · 自动最快" }
    } else if has(&["英国", "英國", "伦敦", "倫敦", "LONDON", "BRITAIN", "🇬🇧"]) || u.contains("UK") || u.contains("GB") {
        RegionInfo { code: "GB", flag: "🇬🇧", name_zh: "英国", auto_tag: "🇬🇧 英国 · 自动最快" }
    } else if has(&["韩国", "韓國", "首尔", "首爾", "KOREA", "SEOUL", "🇰🇷"]) || u.contains("KR") {
        RegionInfo { code: "KR", flag: "🇰🇷", name_zh: "韩国", auto_tag: "🇰🇷 韩国 · 自动最快" }
    } else if has(&["德国", "德國", "法兰克福", "GERMANY", "FRANKFURT", "🇩🇪"]) || u.contains("DE") {
        RegionInfo { code: "DE", flag: "🇩🇪", name_zh: "德国", auto_tag: "🇩🇪 德国 · 自动最快" }
    } else {
        RegionInfo { code: "OTHER", flag: "🌐", name_zh: "其他", auto_tag: "🌐 其他 · 自动最快" }
    }
}

/// Heuristic line-type & ISP/vendor tag extraction from node name and server hostname.
pub fn infer_node_line_tags(tag: &str, server: &str) -> (Option<String>, Option<String>) {
    let combined = format!("{} {}", tag, server);
    let u = combined.to_ascii_uppercase();

    let isp = [
        ("HKT", "HKT"),
        ("HKBN", "HKBN"),
        ("HINET", "Hinet"),
        ("CHUNGHWA", "Hinet"),
        ("AT&T", "AT&T"),
        ("ATT", "AT&T"),
        ("COMCAST", "Comcast"),
        ("VERIZON", "Verizon"),
        ("SOFTBANK", "SoftBank"),
        ("DOCOMO", "Docomo"),
        ("NTT", "NTT"),
        ("KT ", "KT"),
        ("SKT", "SKT"),
        ("STARHUB", "StarHub"),
        ("SINGTEL", "Singtel"),
        ("AWS", "AWS"),
        ("AMAZON", "AWS"),
        ("GCP", "GCP"),
        ("GOOGLE", "GCP"),
        ("AZURE", "Azure"),
        ("CLOUDFLARE", "Cloudflare"),
        ("ORACLE", "Oracle"),
        ("DIGITALOCEAN", "DO"),
        ("VULTR", "Vultr"),
        ("HETZNER", "Hetzner"),
        ("LINODE", "Linode"),
        ("AKAMAI", "Akamai"),
        ("DMIT", "DMIT"),
        ("BANDWAGON", "BWG"),
        ("BWG", "BWG"),
        ("ALIYUN", "Aliyun"),
        ("TENCENT", "Tencent"),
        ("MISAKA", "Misaka"),
        ("OVH", "OVH"),
        ("BGP", "BGP"),
        ("CTCU", "CTCU"),
        ("CMCU", "CMCU"),
        ("CMI", "CMI"),
        ("CN2", "CN2"),
    ]
    .into_iter()
    .find(|(k, _)| u.contains(k))
    .map(|(_, v)| v.to_string());

    let ip_type = if ["家宽", "住宅", "RESIDENTIAL", "HOME", "ISP", "HKT", "HKBN", "HINET", "AT&T", "COMCAST", "VERIZON", "STARHUB", "SINGTEL", "SOFTBANK", "家寬"]
        .iter()
        .any(|k| combined.contains(k) || u.contains(k))
    {
        Some("家宽".to_string())
    } else if ["IEPL", "IPLC", "专线", "專線", "CN2", "GIA"]
        .iter()
        .any(|k| combined.contains(k) || u.contains(k))
    {
        Some("专线".to_string())
    } else if combined.contains("原生") || u.contains("NATIVE") {
        Some("原生".to_string())
    } else if ["IDC", "机房", "機房", "AWS", "GCP", "AZURE", "CLOUDFLARE", "ORACLE", "DIGITALOCEAN", "VULTR", "HETZNER", "LINODE", "DMIT", "BWG", "BANDWAGON", "BGP", "OVH", "CLOUD"]
        .iter()
        .any(|k| combined.contains(k) || u.contains(k))
    {
        Some("IDC".to_string())
    } else {
        None
    };

    (ip_type, isp)
}

/// Detects airport metadata / dummy status nodes (quota, expiry, website announcements).
pub fn is_info_dummy_node(tag: &str) -> bool {
    let u = tag.to_ascii_uppercase();
    [
        "剩余流量",
        "剩餘流量",
        "套餐到期",
        "距离下次重置",
        "距離下次重置",
        "过期时间",
        "過期時間",
        "到期时间",
        "官网",
        "官網",
        "最新网址",
        "防失联",
        "群组",
        "通知",
        "TRAFFIC",
        "EXPIRE",
        "RESET DAY",
    ]
    .iter()
    .any(|k| tag.contains(k) || u.contains(k))
}

/// Strips ANSI escape sequences (e.g. `\x1b[31mFATAL\x1b[0m`) from daemon / sing-box logs.
pub fn strip_ansi_codes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                while let Some(nc) = chars.next() {
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RulePresetProfile {
    #[default]
    FineGrained,
    GlobalDirectCn,
    Minimal,
}

impl RulePresetProfile {
    pub fn all() -> [RulePresetProfile; 3] {
        [
            RulePresetProfile::FineGrained,
            RulePresetProfile::GlobalDirectCn,
            RulePresetProfile::Minimal,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            RulePresetProfile::FineGrained => "精细分流 (推荐)",
            RulePresetProfile::GlobalDirectCn => "全局代理 (国内直连)",
            RulePresetProfile::Minimal => "极简纯净",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyGroupKind {
    Select,
    UrlTest,
    Fallback,
}

impl PolicyGroupKind {
    pub fn label(&self) -> &'static str {
        match self {
            PolicyGroupKind::Select => "手动选择",
            PolicyGroupKind::UrlTest => "自动测速",
            PolicyGroupKind::Fallback => "故障转移",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyGroup {
    pub id: String,
    pub tag: String,
    pub kind: PolicyGroupKind,
    pub members: Vec<String>,
    pub selected: String,
    #[serde(default = "default_test_url")]
    pub test_url: String,
    #[serde(default)]
    pub include_filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default = "default_group_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_group_tolerance_ms")]
    pub tolerance_ms: u32,
}

fn default_test_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}

fn default_group_interval_secs() -> u64 {
    180
}

fn default_group_tolerance_ms() -> u32 {
    50
}

fn filter_matches(tag: &str, expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(re) = regex::RegexBuilder::new(trimmed)
        .case_insensitive(true)
        .build()
    {
        return re.is_match(tag);
    }
    let tag_lc = tag.to_ascii_lowercase();
    trimmed
        .split('|')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|kw| tag_lc.contains(&kw))
}

impl PolicyGroup {
    /// Dynamically resolves policy group members by applying optional regex/keyword
    /// `include_filter` and `exclude_filter` against non-builtin `all_nodes`.
    pub fn resolve_members(&self, all_nodes: &[ProxyNode]) -> Vec<String> {
        let inc = self
            .include_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let exc = self
            .exclude_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut resolved = Vec::new();
        let mut push_unique = |t: String| {
            if !resolved.iter().any(|x| x == &t) {
                resolved.push(t);
            }
        };

        if let Some(inc_pat) = inc {
            for node in all_nodes {
                if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
                    continue;
                }
                if filter_matches(&node.tag, inc_pat)
                    && exc.map(|e| !filter_matches(&node.tag, e)).unwrap_or(true)
                {
                    push_unique(node.tag.clone());
                }
            }
            for m in &self.members {
                if matches!(m.as_str(), "DIRECT" | "BLOCK")
                    || exc.map(|e| !filter_matches(m, e)).unwrap_or(true)
                {
                    push_unique(m.clone());
                }
            }
        } else {
            for m in &self.members {
                if matches!(m.as_str(), "DIRECT" | "BLOCK")
                    || exc.map(|e| !filter_matches(m, e)).unwrap_or(true)
                {
                    push_unique(m.clone());
                }
            }
        }

        if resolved.is_empty() {
            resolved.push("DIRECT".into());
        }
        resolved
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    #[default]
    PreferIpv4,
    Ipv4Only,
    PreferIpv6,
}

impl DnsStrategy {
    pub fn as_singbox_str(&self) -> &'static str {
        match self {
            DnsStrategy::PreferIpv4 => "prefer_ipv4",
            DnsStrategy::Ipv4Only => "ipv4_only",
            DnsStrategy::PreferIpv6 => "prefer_ipv6",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            DnsStrategy::PreferIpv4 => "IPv4 优先",
            DnsStrategy::Ipv4Only => "仅 IPv4",
            DnsStrategy::PreferIpv6 => "IPv6 优先",
        }
    }

    pub fn all() -> [DnsStrategy; 3] {
        [
            DnsStrategy::PreferIpv4,
            DnsStrategy::Ipv4Only,
            DnsStrategy::PreferIpv6,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEntry {
    pub id: String,
    pub domain: String,
    pub ip: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsConfig {
    pub local_dns: String,
    pub remote_dns: String,
    pub fallback_dns: String,
    #[serde(default)]
    pub strategy: DnsStrategy,
    #[serde(default = "default_true")]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_fakeip_range")]
    pub fake_ip_inet4_range: String,
    #[serde(default = "default_fakeip_exclude")]
    pub fake_ip_exclude: Vec<String>,
    #[serde(default = "default_true")]
    pub bypass_cn_dns: bool,
    #[serde(default)]
    pub hosts: Vec<HostEntry>,
}

fn default_fakeip_range() -> String {
    "198.18.0.0/15".into()
}

fn default_fakeip_exclude() -> Vec<String> {
    vec![
        "localhost".into(),
        "local".into(),
        "localdomain".into(),
        "lan".into(),
        "internal".into(),
        "orb.local".into(),
        "ts.net".into(),
        "home.arpa".into(),
        "ntp.apple.com".into(),
        "time.apple.com".into(),
        "pool.ntp.org".into(),
        "msftconnecttest.com".into(),
        "msftncsi.com".into(),
        "music.163.com".into(),
        "y.qq.com".into(),
        "bilibili.com".into(),
    ]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            local_dns: "local".into(),
            remote_dns: "https://1.1.1.1/dns-query".into(),
            fallback_dns: "tls://8.8.8.8".into(),
            strategy: DnsStrategy::PreferIpv4,
            fake_ip_enabled: true,
            fake_ip_inet4_range: default_fakeip_range(),
            fake_ip_exclude: default_fakeip_exclude(),
            bypass_cn_dns: true,
            hosts: vec![HostEntry {
                id: "host-dev-local".into(),
                domain: "dev.local".into(),
                ip: "127.0.0.1".into(),
                enabled: true,
            }],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    Port,
    ProcessName,
    RuleSet,
    GeoSite,
    GeoIp,
}

impl RuleKind {
    pub fn badge(&self) -> &'static str {
        match self {
            RuleKind::Domain => "DOMAIN",
            RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
            RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
            RuleKind::IpCidr => "IP-CIDR",
            RuleKind::Port => "PORT",
            RuleKind::ProcessName => "PROCESS-NAME",
            RuleKind::RuleSet => "RULE-SET",
            RuleKind::GeoSite => "GEOSITE",
            RuleKind::GeoIp => "GEOIP",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RuleKind::Domain => "精确域名",
            RuleKind::DomainSuffix => "域名后缀",
            RuleKind::DomainKeyword => "域名关键词",
            RuleKind::IpCidr => "IP 网段",
            RuleKind::Port => "目标端口",
            RuleKind::ProcessName => "进程名",
            RuleKind::RuleSet => "远程规则集",
            RuleKind::GeoSite => "GeoSite",
            RuleKind::GeoIp => "GeoIP",
        }
    }

    pub fn singbox_field(&self) -> &'static str {
        match self {
            RuleKind::Domain => "domain",
            RuleKind::DomainSuffix => "domain_suffix",
            RuleKind::DomainKeyword => "domain_keyword",
            RuleKind::IpCidr => "ip_cidr",
            RuleKind::Port => "port",
            RuleKind::ProcessName => "process_name",
            RuleKind::RuleSet => "rule_set",
            RuleKind::GeoSite => "geosite",
            RuleKind::GeoIp => "geoip",
        }
    }

    pub fn all() -> [RuleKind; 9] {
        [
            RuleKind::DomainSuffix,
            RuleKind::Domain,
            RuleKind::DomainKeyword,
            RuleKind::IpCidr,
            RuleKind::Port,
            RuleKind::ProcessName,
            RuleKind::RuleSet,
            RuleKind::GeoSite,
            RuleKind::GeoIp,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRule {
    pub id: String,
    pub kind: RuleKind,
    pub pattern: String,
    pub target_outbound: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub last_updated: String,
    #[serde(default)]
    pub last_updated_unix: u64,
    pub node_count: usize,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub expire_unix: u64,
    #[serde(default)]
    pub update_interval_hours: u64,
    #[serde(default)]
    pub home_url: Option<String>,
    #[serde(default)]
    pub include_regex: Option<String>,
    #[serde(default)]
    pub exclude_regex: Option<String>,
    #[serde(default)]
    pub rename_from: Option<String>,
    #[serde(default)]
    pub rename_to: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub raw_file_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppMatcher {
    ProcessName(String),
    ProcessPath(String),
    DirectoryPrefix(String),
}

impl AppMatcher {
    pub fn badge(&self) -> &'static str {
        match self {
            AppMatcher::ProcessName(_) => "进程名",
            AppMatcher::ProcessPath(_) => "精确路径",
            AppMatcher::DirectoryPrefix(_) => "目录/应用包",
        }
    }

    pub fn value(&self) -> &str {
        match self {
            AppMatcher::ProcessName(v)
            | AppMatcher::ProcessPath(v)
            | AppMatcher::DirectoryPrefix(v) => v,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub id: String,
    pub display_name: String,
    pub matcher: AppMatcher,
    #[serde(default)]
    pub extra_matchers: Vec<AppMatcher>,
    pub target_outbound: String,
    #[serde(default)]
    pub mitm_enabled: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CronScript {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_cron_interval")]
    pub interval_secs: u64,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub script_url: Option<String>,
    #[serde(default)]
    pub last_run: String,
    #[serde(default)]
    pub last_output: String,
}

fn default_cron_interval() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SurgeModule {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(default)]
    pub rewrite_rules: Vec<RewriteRule>,
    #[serde(default)]
    pub mitm_hostnames: Vec<String>,
    #[serde(default)]
    pub cron_scripts: Vec<CronScript>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileEntry {
    pub id: String,
    pub name: String,
    pub file_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileStore {
    pub active_id: String,
    pub profiles: Vec<ProfileEntry>,
}

impl ProfileStore {
    pub fn index_path(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("profiles.json")
    }

    pub fn profile_path(&self, data_dir: &Path, id: &str) -> std::path::PathBuf {
        let fname = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.file_name.as_str())
            .unwrap_or("config.json");
        data_dir.join(fname)
    }

    pub fn active_name(&self) -> &str {
        self.profiles
            .iter()
            .find(|p| p.id == self.active_id)
            .map(|p| p.name.as_str())
            .unwrap_or("日常主力")
    }

    pub fn load_or_init(data_dir: &Path) -> Self {
        let _ = std::fs::create_dir_all(data_dir);
        let idx = Self::index_path(data_dir);
        if let Some(store) = load_json_with_backup::<ProfileStore>(&idx) {
            if !store.profiles.is_empty() {
                return store;
            }
        }
        let default = Self {
            active_id: "default".into(),
            profiles: vec![ProfileEntry {
                id: "default".into(),
                name: "日常主力".into(),
                file_name: "config.json".into(),
            }],
        };
        let _ = default.save(data_dir);
        default
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        write_file_atomic_with_backup(&Self::index_path(data_dir), &json)
    }

    pub fn load_profile(&self, data_dir: &Path, id: &str) -> AppConfig {
        let path = self.profile_path(data_dir, id);
        AppConfig::load_from_file(&path).unwrap_or_else(|_| AppConfig::clean_default())
    }

    pub fn save_profile(&self, data_dir: &Path, id: &str, config: &AppConfig) -> Result<()> {
        let path = self.profile_path(data_dir, id);
        config.save_to_file(&path)
    }

    pub fn create_profile(&mut self, data_dir: &Path, name: &str, seed: &AppConfig) -> Result<ProfileEntry> {
        let id = uuid::Uuid::new_v4().to_string();
        let short: String = id.chars().take(8).collect();
        let entry = ProfileEntry {
            id: id.clone(),
            name: name.trim().to_string(),
            file_name: format!("profile-{}.json", short),
        };
        seed.save_to_file(&data_dir.join(&entry.file_name))?;
        self.profiles.push(entry.clone());
        self.active_id = id;
        self.save(data_dir)?;
        Ok(entry)
    }

    pub fn delete_profile(&mut self, data_dir: &Path, id: &str) -> bool {
        if self.profiles.len() <= 1 {
            return false;
        }
        if let Some(pos) = self.profiles.iter().position(|p| p.id == id) {
            let removed = self.profiles.remove(pos);
            let _ = std::fs::remove_file(data_dir.join(removed.file_name));
            if self.active_id == id {
                self.active_id = self.profiles[0].id.clone();
            }
            let _ = self.save(data_dir);
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BreakpointRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host_contains: String,
    #[serde(default)]
    pub path_contains: String,
    #[serde(default = "default_true")]
    pub break_request: bool,
    #[serde(default)]
    pub break_response: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvalResult {
    pub query: String,
    pub matched_kind: String,
    pub matched_pattern: String,
    pub rule_index: Option<usize>,
    pub outbound: String,
    pub resolved_chain: Vec<String>,
    pub mitm_intercepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host_contains: String,
    #[serde(default)]
    pub path_contains: String,
    #[serde(default)]
    pub add_request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub del_request_headers: Vec<String>,
    #[serde(default)]
    pub add_response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub del_response_headers: Vec<String>,
    #[serde(default)]
    pub map_local_status: Option<u16>,
    #[serde(default)]
    pub map_local_body: Option<String>,
    #[serde(default)]
    pub map_local_content_type: Option<String>,
    #[serde(default)]
    pub map_local_file: Option<String>,
    #[serde(default)]
    pub map_remote_url: Option<String>,
    #[serde(default)]
    pub body_replace_from: Option<String>,
    #[serde(default)]
    pub body_replace_to: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub script_url: Option<String>,
    #[serde(default)]
    pub url_regex: Option<String>,
    #[serde(default)]
    pub url_redirect: Option<String>,
    #[serde(default)]
    pub url_redirect_status: Option<u16>,
    #[serde(default)]
    pub reject: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MitmConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub egress_socks_port: u16,
    #[serde(default = "default_dns_capture_port")]
    pub dns_capture_port: u16,
    pub quic_downgrade: bool,
    #[serde(default)]
    pub capture_all_http: bool,
    pub body_spill_bytes: usize,
    #[serde(default = "default_mitm_hostnames")]
    pub hostnames: Vec<String>,
    #[serde(default = "default_slow_threshold_ms")]
    pub slow_threshold_ms: u64,
}

fn default_slow_threshold_ms() -> u64 {
    1000
}

fn default_dns_capture_port() -> u16 {
    18853
}

fn default_mitm_hostnames() -> Vec<String> {
    vec![
        "-*.apple.com".into(),
        "-*.icloud.com".into(),
        "-*.mzstatic.com".into(),
        "*".into(),
    ]
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: 18888,
            egress_socks_port: 18889,
            dns_capture_port: default_dns_capture_port(),
            quic_downgrade: true,
            capture_all_http: false,
            body_spill_bytes: 65_536,
            hostnames: default_mitm_hostnames(),
            slow_threshold_ms: default_slow_threshold_ms(),
        }
    }
}

/// Evaluates Surge `[MITM] hostname` semantics.
/// Negative entries (`-pattern`) take highest precedence and trigger zero-touch TLS passthrough.
pub fn should_mitm_host(host: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut has_positive = false;
    let mut matched_positive = false;

    for raw in patterns {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() || p == "%append%" || p == "%insert%" {
            continue;
        }
        if let Some(neg) = p.strip_prefix('-') {
            if hostname_glob_match(&h, neg.trim()) {
                return false;
            }
        } else {
            has_positive = true;
            if hostname_glob_match(&h, &p) {
                matched_positive = true;
            }
        }
    }

    if has_positive {
        matched_positive
    } else {
        true
    }
}

fn hostname_glob_match(host: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{}", suffix));
    }
    if let Some(suffix) = pattern.strip_prefix('.') {
        return host == suffix || host.ends_with(pattern);
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return host.starts_with(&format!("{}.", prefix));
    }
    host == pattern
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunConfig {
    #[serde(default = "default_tun_stack")]
    pub stack: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default = "default_true")]
    pub direct_private_ip: bool,
    #[serde(default = "default_true")]
    pub bypass_sniff_server_first: bool,
    #[serde(default = "default_route_exclude_address")]
    pub route_exclude_address: Vec<String>,
    #[serde(default = "default_bypass_sniff_ports")]
    pub bypass_sniff_ports: Vec<u16>,
    #[serde(default = "default_bypass_sniff_processes")]
    pub bypass_sniff_processes: Vec<String>,
}

fn default_tun_stack() -> String {
    "mixed".into()
}

fn default_tun_mtu() -> u32 {
    if cfg!(target_os = "macos") {
        9000
    } else {
        1500
    }
}

fn default_route_exclude_address() -> Vec<String> {
    vec![
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "100.64.0.0/10".into(),
        "169.254.0.0/16".into(),
        "224.0.0.0/4".into(),
    ]
}

fn default_bypass_sniff_ports() -> Vec<u16> {
    vec![22, 21, 25, 110, 143, 3306, 5432, 6379, 27017, 1433, 3389, 5900]
}

fn default_bypass_sniff_processes() -> Vec<String> {
    vec![
        "Termius".into(),
        "Termius Helper".into(),
        "TablePlus".into(),
        "Navicat Premium".into(),
        "DataGrip".into(),
        "Royal TSX".into(),
        "ssh".into(),
    ]
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            stack: default_tun_stack(),
            mtu: default_tun_mtu(),
            strict_route: false,
            direct_private_ip: true,
            bypass_sniff_server_first: true,
            route_exclude_address: default_route_exclude_address(),
            bypass_sniff_ports: default_bypass_sniff_ports(),
            bypass_sniff_processes: default_bypass_sniff_processes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkChaosConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub host_contains: String,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub bandwidth_kbps: u64,
    #[serde(default)]
    pub drop_percent: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    #[default]
    SurgeCarbon,
    SurgeLight,
    ComicPop,
    SakuraAnime,
    CyberMatrix,
}

impl ThemePreset {
    pub fn all() -> [ThemePreset; 5] {
        [
            ThemePreset::SurgeCarbon,
            ThemePreset::SurgeLight,
            ThemePreset::ComicPop,
            ThemePreset::SakuraAnime,
            ThemePreset::CyberMatrix,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            ThemePreset::SurgeCarbon => "Surge 碳灰",
            ThemePreset::SurgeLight => "Surge 白瓷",
            ThemePreset::ComicPop => "漫画波普",
            ThemePreset::SakuraAnime => "樱花物语",
            ThemePreset::CyberMatrix => "赛博霓虹",
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self {
            ThemePreset::SurgeCarbon => "克制中性碳灰 · 经典极客",
            ThemePreset::SurgeLight => "通透纯白陶瓷 · 日间清爽",
            ThemePreset::ComicPop => "日系卡通粗描边 · 活泼撞色",
            ThemePreset::SakuraAnime => "梦幻粉紫毛玻璃 · 二次元",
            ThemePreset::CyberMatrix => "暗夜霓虹青粉 · 未来感",
        }
    }

    pub fn default_wallpaper(&self) -> &'static str {
        match self {
            ThemePreset::SurgeCarbon => "none",
            ThemePreset::SurgeLight => "none",
            ThemePreset::ComicPop => "comic-pop",
            ThemePreset::SakuraAnime => "sakura-anime",
            ThemePreset::CyberMatrix => "cyber-neon",
        }
    }

    pub fn is_light(&self) -> bool {
        matches!(
            self,
            ThemePreset::SurgeLight | ThemePreset::ComicPop | ThemePreset::SakuraAnime
        )
    }

    pub fn is_comic(&self) -> bool {
        *self == ThemePreset::ComicPop
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UiFontStyle {
    #[default]
    System,
    Rounded,
    Mono,
}

impl UiFontStyle {
    pub fn all() -> [UiFontStyle; 3] {
        [UiFontStyle::System, UiFontStyle::Rounded, UiFontStyle::Mono]
    }

    pub fn label(&self) -> &'static str {
        match self {
            UiFontStyle::System => "系统优雅",
            UiFontStyle::Rounded => "圆润卡通",
            UiFontStyle::Mono => "极客等宽",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SidebarMenuItem {
    pub key: String,
    pub visible: bool,
}

pub fn default_sidebar_items() -> Vec<SidebarMenuItem> {
    [
        "overview",
        "exit_lab",
        "activity",
        "nodes",
        "apps",
        "rules",
        "modules",
        "capture",
        "toolkit",
        "logs",
        "dns",
        "appearance",
    ]
    .into_iter()
    .map(|k| SidebarMenuItem {
        key: k.to_string(),
        visible: true,
    })
    .collect()
}

pub fn default_tray_tiles() -> Vec<String> {
    vec![
        "sys_proxy".into(),
        "tun".into(),
        "mitm".into(),
        "rewrite".into(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccentColor {
    #[default]
    ThemeDefault,
    ElectricBlue,
    GeekCyan,
    Emerald,
    SakuraPink,
    SunsetOrange,
    Amethyst,
}

impl AccentColor {
    pub fn all() -> [AccentColor; 7] {
        [
            AccentColor::ThemeDefault,
            AccentColor::ElectricBlue,
            AccentColor::GeekCyan,
            AccentColor::Emerald,
            AccentColor::SakuraPink,
            AccentColor::SunsetOrange,
            AccentColor::Amethyst,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            AccentColor::ThemeDefault => "跟随主题",
            AccentColor::ElectricBlue => "电光蓝",
            AccentColor::GeekCyan => "极客青",
            AccentColor::Emerald => "翡翠绿",
            AccentColor::SakuraPink => "樱花粉",
            AccentColor::SunsetOrange => "日落橙",
            AccentColor::Amethyst => "紫水晶",
        }
    }

    pub fn swatch_hex(&self) -> u32 {
        match self {
            AccentColor::ThemeDefault => 0x6b7280,
            AccentColor::ElectricBlue => 0x0a84ff,
            AccentColor::GeekCyan => 0x06b6d4,
            AccentColor::Emerald => 0x10b981,
            AccentColor::SakuraPink => 0xec4899,
            AccentColor::SunsetOrange => 0xf97316,
            AccentColor::Amethyst => 0x8b5cf6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppLocale {
    #[default]
    Auto,
    ZhCn,
    ZhTw,
    EnUs,
    JaJp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedLocale {
    ZhCn,
    ZhTw,
    EnUs,
    JaJp,
}

impl ResolvedLocale {
    pub fn to_u8(self) -> u8 {
        match self {
            ResolvedLocale::ZhCn => 0,
            ResolvedLocale::ZhTw => 1,
            ResolvedLocale::EnUs => 2,
            ResolvedLocale::JaJp => 3,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => ResolvedLocale::ZhTw,
            2 => ResolvedLocale::EnUs,
            3 => ResolvedLocale::JaJp,
            _ => ResolvedLocale::ZhCn,
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            ResolvedLocale::ZhCn => "简",
            ResolvedLocale::ZhTw => "繁",
            ResolvedLocale::EnUs => "EN",
            ResolvedLocale::JaJp => "日",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            ResolvedLocale::ZhCn => "zh-CN",
            ResolvedLocale::ZhTw => "zh-TW",
            ResolvedLocale::EnUs => "en-US",
            ResolvedLocale::JaJp => "ja-JP",
        }
    }
}

/// Parses a POSIX/BCP-47 locale string such as `zh_CN.UTF-8`, `zh-Hant-HK`, `en_US`, `ja_JP.UTF-8`.
pub fn parse_locale_tag(raw: &str) -> Option<ResolvedLocale> {
    let norm = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
        .replace('_', "-")
        .to_ascii_lowercase();
    if norm.is_empty() || norm == "c" || norm == "posix" {
        return None;
    }
    if norm.starts_with("zh") {
        if norm.contains("hant")
            || norm.contains("-tw")
            || norm.contains("-hk")
            || norm.contains("-mo")
        {
            Some(ResolvedLocale::ZhTw)
        } else {
            Some(ResolvedLocale::ZhCn)
        }
    } else if norm.starts_with("ja") {
        Some(ResolvedLocale::JaJp)
    } else if norm.starts_with("en") {
        Some(ResolvedLocale::EnUs)
    } else {
        None
    }
}

pub fn detect_system_locale() -> ResolvedLocale {
    static DETECTED: std::sync::OnceLock<ResolvedLocale> = std::sync::OnceLock::new();
    *DETECTED.get_or_init(|| {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(loc) = parse_locale_tag(&val) {
                    return loc;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("defaults")
                .args(["read", "-g", "AppleLocale"])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    if let Some(loc) = parse_locale_tag(&s) {
                        return loc;
                    }
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            let lang_id = unsafe { GetUserDefaultUILanguage() };
            return match lang_id {
                0x0404 | 0x0C04 | 0x1004 | 0x1404 => ResolvedLocale::ZhTw,
                0x0804 => ResolvedLocale::ZhCn,
                0x0411 => ResolvedLocale::JaJp,
                _ => ResolvedLocale::EnUs,
            };
        }
        #[allow(unreachable_code)]
        ResolvedLocale::ZhCn
    })
}

impl AppLocale {
    pub fn all() -> [AppLocale; 5] {
        [
            AppLocale::Auto,
            AppLocale::ZhCn,
            AppLocale::ZhTw,
            AppLocale::EnUs,
            AppLocale::JaJp,
        ]
    }

    pub fn code(&self) -> &'static str {
        match self {
            AppLocale::Auto => "auto",
            AppLocale::ZhCn => "zh-CN",
            AppLocale::ZhTw => "zh-TW",
            AppLocale::EnUs => "en-US",
            AppLocale::JaJp => "ja-JP",
        }
    }

    pub fn short_badge(&self) -> &'static str {
        match self {
            AppLocale::Auto => "Auto",
            AppLocale::ZhCn => "简",
            AppLocale::ZhTw => "繁",
            AppLocale::EnUs => "EN",
            AppLocale::JaJp => "日",
        }
    }

    pub fn native_label(&self) -> &'static str {
        match self {
            AppLocale::Auto => "跟随系统 (Auto)",
            AppLocale::ZhCn => "简体中文",
            AppLocale::ZhTw => "繁體中文",
            AppLocale::EnUs => "English",
            AppLocale::JaJp => "日本語",
        }
    }

    pub fn resolve(&self) -> ResolvedLocale {
        match self {
            AppLocale::Auto => detect_system_locale(),
            AppLocale::ZhCn => ResolvedLocale::ZhCn,
            AppLocale::ZhTw => ResolvedLocale::ZhTw,
            AppLocale::EnUs => ResolvedLocale::EnUs,
            AppLocale::JaJp => ResolvedLocale::JaJp,
        }
    }

    pub fn next(&self) -> Self {
        match self.resolve() {
            ResolvedLocale::ZhCn => AppLocale::ZhTw,
            ResolvedLocale::ZhTw => AppLocale::EnUs,
            ResolvedLocale::EnUs => AppLocale::JaJp,
            ResolvedLocale::JaJp => AppLocale::ZhCn,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiConfig {
    #[serde(default)]
    pub locale: AppLocale,
    #[serde(default)]
    pub theme_preset: ThemePreset,
    #[serde(default)]
    pub accent_color: AccentColor,
    #[serde(default = "default_wallpaper_preset")]
    pub wallpaper_preset: String,
    #[serde(default)]
    pub custom_wallpaper_path: Option<String>,
    #[serde(default = "default_wallpaper_opacity")]
    pub wallpaper_opacity: f32,
    #[serde(default = "default_card_glass_opacity")]
    pub card_glass_opacity: f32,
    #[serde(default)]
    pub font_style: UiFontStyle,
    #[serde(default)]
    pub sidebar_collapsed: bool,
    #[serde(default = "default_sidebar_items")]
    pub sidebar_items: Vec<SidebarMenuItem>,
    #[serde(default = "default_tray_tiles")]
    pub tray_tiles: Vec<String>,
    #[serde(default = "default_true")]
    pub tray_show_chart: bool,
    #[serde(default = "default_true")]
    pub tray_show_policy: bool,
    #[serde(default)]
    pub show_menubar_speed: bool,
}

fn default_wallpaper_preset() -> String {
    "none".into()
}

fn default_wallpaper_opacity() -> f32 {
    0.42
}

fn default_card_glass_opacity() -> f32 {
    0.84
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            locale: AppLocale::Auto,
            theme_preset: ThemePreset::SurgeCarbon,
            accent_color: AccentColor::ThemeDefault,
            wallpaper_preset: default_wallpaper_preset(),
            custom_wallpaper_path: None,
            wallpaper_opacity: default_wallpaper_opacity(),
            card_glass_opacity: default_card_glass_opacity(),
            font_style: UiFontStyle::System,
            sidebar_collapsed: false,
            sidebar_items: default_sidebar_items(),
            tray_tiles: default_tray_tiles(),
            tray_show_chart: true,
            tray_show_policy: true,
            show_menubar_speed: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub proxy_enabled: bool,
    pub mode: ProxyMode,
    pub inbound_mode: InboundMode,
    pub mixed_port: u16,
    #[serde(default = "default_clash_api_port")]
    pub clash_api_port: u16,
    #[serde(default = "default_url_test_url")]
    pub url_test_url: String,
    #[serde(default = "default_system_proxy_bypass")]
    pub system_proxy_bypass: Vec<String>,
    pub default_outbound: String,
    pub nodes: Vec<ProxyNode>,
    pub app_rules: Vec<AppRule>,
    pub rewrite_rules: Vec<RewriteRule>,
    pub mitm: MitmConfig,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub chaos: NetworkChaosConfig,
    #[serde(default)]
    pub ui: UiConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub route_rules: Vec<RouteRule>,
    #[serde(default)]
    pub policy_groups: Vec<PolicyGroup>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionSource>,
    #[serde(default = "default_true")]
    pub rewrite_enabled: bool,
    #[serde(default)]
    pub breakpoint_rules: Vec<BreakpointRule>,
    #[serde(default)]
    pub modules: Vec<SurgeModule>,
    #[serde(default)]
    pub theme_light: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub ponte_enabled: bool,
    #[serde(default = "default_ponte_port")]
    pub ponte_port: u16,
    #[serde(default = "default_ponte_token")]
    pub ponte_token: String,
    #[serde(default)]
    pub cron_scripts: Vec<CronScript>,
    #[serde(default)]
    pub override_enabled: bool,
    #[serde(default)]
    pub override_script: String,
    #[serde(default)]
    pub rule_preset: RulePresetProfile,
    #[serde(default)]
    pub ruleset_last_synced: Option<String>,
    #[serde(default = "default_true")]
    pub auto_close_connections_on_switch: bool,
    #[serde(default = "default_true")]
    pub unified_delay: bool,
    #[serde(default)]
    pub schema_version: u32,
}

fn default_ponte_port() -> u16 {
    19999
}

fn default_ponte_token() -> String {
    "netprism-ponte-token".into()
}

fn default_clash_api_port() -> u16 {
    9090
}

fn default_url_test_url() -> String {
    "http://www.gstatic.com/generate_204".into()
}

pub fn default_system_proxy_bypass() -> Vec<String> {
    vec![
        "127.0.0.1".into(),
        "localhost".into(),
        "*.local".into(),
        "169.254/16".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "*.lan".into(),
        "*.internal".into(),
        "*.orb.local".into(),
        "*.ts.net".into(),
    ]
}

impl AppConfig {
    pub fn default_policy_groups() -> Vec<PolicyGroup> {
        vec![
            PolicyGroup {
                id: "grp-proxy".into(),
                tag: "Proxy".into(),
                kind: PolicyGroupKind::Select,
                members: vec![
                    "Auto-Fastest".into(),
                    "JP-Game-HY2".into(),
                    "SG-LowLatency-VLESS".into(),
                    "US-General-Trojan".into(),
                    "DIRECT".into(),
                ],
                selected: "Auto-Fastest".into(),
                test_url: default_test_url(),
                include_filter: None,
                exclude_filter: None,
                interval_secs: default_group_interval_secs(),
                tolerance_ms: default_group_tolerance_ms(),
            },
            PolicyGroup {
                id: "grp-game".into(),
                tag: "Game-Lines".into(),
                kind: PolicyGroupKind::Select,
                members: vec![
                    "JP-Game-HY2".into(),
                    "SG-LowLatency-VLESS".into(),
                    "DIRECT".into(),
                ],
                selected: "JP-Game-HY2".into(),
                test_url: default_test_url(),
                include_filter: None,
                exclude_filter: None,
                interval_secs: default_group_interval_secs(),
                tolerance_ms: default_group_tolerance_ms(),
            },
            PolicyGroup {
                id: "grp-auto".into(),
                tag: "Auto-Fastest".into(),
                kind: PolicyGroupKind::UrlTest,
                members: vec![
                    "JP-Game-HY2".into(),
                    "SG-LowLatency-VLESS".into(),
                    "US-General-Trojan".into(),
                ],
                selected: "JP-Game-HY2".into(),
                test_url: default_test_url(),
                include_filter: None,
                exclude_filter: None,
                interval_secs: default_group_interval_secs(),
                tolerance_ms: default_group_tolerance_ms(),
            },
        ]
    }

    pub fn default_route_rules() -> Vec<RouteRule> {
        vec![
            RouteRule {
                id: "rr-openai".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "openai.com".into(),
                target_outbound: "Proxy".into(),
                note: "OpenAI API 与网页".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-github".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "github.com".into(),
                target_outbound: "Proxy".into(),
                note: "代码托管加速".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-steam".into(),
                kind: RuleKind::DomainKeyword,
                pattern: "steamcontent".into(),
                target_outbound: "DIRECT".into(),
                note: "Steam 游戏下载直连".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-lan-192".into(),
                kind: RuleKind::IpCidr,
                pattern: "192.168.0.0/16".into(),
                target_outbound: "DIRECT".into(),
                note: "局域网直连".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-lan-10".into(),
                kind: RuleKind::IpCidr,
                pattern: "10.0.0.0/8".into(),
                target_outbound: "DIRECT".into(),
                note: "内网直连".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-ads".into(),
                kind: RuleKind::GeoSite,
                pattern: "category-ads-all".into(),
                target_outbound: "BLOCK".into(),
                note: "广告与跟踪域名拦截".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-gs-cn".into(),
                kind: RuleKind::GeoSite,
                pattern: "cn".into(),
                target_outbound: "DIRECT".into(),
                note: "国内站点直连".into(),
                enabled: true,
                source_id: None,
            },
            RouteRule {
                id: "rr-gi-cn".into(),
                kind: RuleKind::GeoIp,
                pattern: "cn".into(),
                target_outbound: "DIRECT".into(),
                note: "国内 IP 直连".into(),
                enabled: true,
                source_id: None,
            },
        ]
    }

    pub fn sample_default() -> Self {
        let nodes = vec![
            ProxyNode {
                id: "node-jp-hy2".into(),
                tag: "JP-Game-HY2".into(),
                protocol: ProxyProtocol::Hysteria2,
                server: "jp-game.example.net".into(),
                port: 8443,
                password_or_uuid: "demo-hy2-pass".into(),
                method_or_flow: String::new(),
                tls: true,
                sni: Some("jp-game.example.net".into()),
                reality_public_key: None,
                reality_short_id: None,
                udp: true,
                latency_ms: Some(38),
                skip_cert_verify: false,
                network: None,
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                alpn: Vec::new(),
                obfs: None,
                obfs_password: None,
                alter_id: 0,
                source_id: None,
                detour: None,
                wg_peer_public_key: None,
                wg_local_address: None,
                wg_mtu: None,
                ssh_private_key: None,
                plugin: None,
                plugin_opts: None,
                client_fingerprint: None,
                ws_max_early_data: None,
                ws_early_data_header: None,
                udp_over_tcp: false,
                hy2_up_mbps: None,
                hy2_down_mbps: None,
                tuic_congestion: None,
                ip_type: None,
                isp_org: None,
                exit_country: None,
            },
            ProxyNode {
                id: "node-sg-vless".into(),
                tag: "SG-LowLatency-VLESS".into(),
                protocol: ProxyProtocol::Vless,
                server: "sg-edge.example.net".into(),
                port: 443,
                password_or_uuid: "11111111-2222-3333-4444-555555555555".into(),
                method_or_flow: "xtls-rprx-vision".into(),
                tls: true,
                sni: Some("www.microsoft.com".into()),
                reality_public_key: Some("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into()),
                reality_short_id: Some("a1b2c3d4".into()),
                udp: true,
                latency_ms: Some(54),
                skip_cert_verify: false,
                network: None,
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                alpn: Vec::new(),
                obfs: None,
                obfs_password: None,
                alter_id: 0,
                source_id: None,
                detour: None,
                wg_peer_public_key: None,
                wg_local_address: None,
                wg_mtu: None,
                ssh_private_key: None,
                plugin: None,
                plugin_opts: None,
                client_fingerprint: None,
                ws_max_early_data: None,
                ws_early_data_header: None,
                udp_over_tcp: false,
                hy2_up_mbps: None,
                hy2_down_mbps: None,
                tuic_congestion: None,
                ip_type: None,
                isp_org: None,
                exit_country: None,
            },
            ProxyNode {
                id: "node-us-trojan".into(),
                tag: "US-General-Trojan".into(),
                protocol: ProxyProtocol::Trojan,
                server: "us-west.example.net".into(),
                port: 443,
                password_or_uuid: "demo-trojan-pass".into(),
                method_or_flow: String::new(),
                tls: true,
                sni: Some("us-west.example.net".into()),
                reality_public_key: None,
                reality_short_id: None,
                udp: true,
                latency_ms: Some(142),
                skip_cert_verify: false,
                network: None,
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                alpn: Vec::new(),
                obfs: None,
                obfs_password: None,
                alter_id: 0,
                source_id: None,
                detour: None,
                wg_peer_public_key: None,
                wg_local_address: None,
                wg_mtu: None,
                ssh_private_key: None,
                plugin: None,
                plugin_opts: None,
                client_fingerprint: None,
                ws_max_early_data: None,
                ws_early_data_header: None,
                udp_over_tcp: false,
                hy2_up_mbps: None,
                hy2_down_mbps: None,
                tuic_congestion: None,
                ip_type: None,
                isp_org: None,
                exit_country: None,
            },
            ProxyNode::direct(),
            ProxyNode::block(),
        ];

        let app_rules = vec![
            AppRule {
                id: "rule-game-a".into(),
                display_name: "Game A (日服专线)".into(),
                matcher: AppMatcher::DirectoryPrefix(if cfg!(windows) {
                    r"C:\Games\GameA".into()
                } else {
                    "/Applications/GameA.app".into()
                }),
                extra_matchers: vec![AppMatcher::ProcessName("GameALauncher".into())],
                target_outbound: "JP-Game-HY2".into(),
                mitm_enabled: false,
                enabled: true,
            },
            AppRule {
                id: "rule-game-b".into(),
                display_name: "Game B (新服专线)".into(),
                matcher: AppMatcher::DirectoryPrefix(if cfg!(windows) {
                    r"C:\Games\GameB".into()
                } else {
                    "/Applications/GameB.app".into()
                }),
                extra_matchers: Vec::new(),
                target_outbound: "SG-LowLatency-VLESS".into(),
                mitm_enabled: false,
                enabled: true,
            },
            AppRule {
                id: "rule-dev-browser".into(),
                display_name: "API 调试浏览器".into(),
                matcher: AppMatcher::ProcessName(if cfg!(windows) {
                    "chrome.exe".into()
                } else {
                    "Google Chrome".into()
                }),
                extra_matchers: Vec::new(),
                target_outbound: "Proxy".into(),
                mitm_enabled: true,
                enabled: true,
            },
        ];

        let rewrite_rules = vec![
            RewriteRule {
                id: "rw-debug-header".into(),
                name: "注入调试标识 Header".into(),
                enabled: true,
                host_contains: "127.0.0.1".into(),
                path_contains: String::new(),
                add_request_headers: vec![("X-NetPrism-Debug".into(), "true".into())],
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Intercepted-By".into(), "NetPrism".into())],
                del_response_headers: Vec::new(),
                map_local_status: None,
                map_local_body: None,
                map_local_content_type: None,
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: None,
                body_replace_to: None,
                script: None,
                script_url: None,
                url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
            RewriteRule {
                id: "rw-mock-config".into(),
                name: "Map Local 示例 (/mock/config)".into(),
                enabled: true,
                host_contains: String::new(),
                path_contains: "/mock/config".into(),
                add_request_headers: Vec::new(),
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Mocked".into(), "1".into())],
                del_response_headers: Vec::new(),
                map_local_status: Some(200),
                map_local_body: Some(r#"{"feature_flag":true,"env":"netprism-local"}"#.into()),
                map_local_content_type: Some("application/json".into()),
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: None,
                body_replace_to: None,
                script: None,
                script_url: None,
                url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
        ];

        Self {
            proxy_enabled: false,
            mode: ProxyMode::Rule,
            inbound_mode: InboundMode::Tun,
            mixed_port: 7890,
            clash_api_port: default_clash_api_port(),
            url_test_url: default_url_test_url(),
            system_proxy_bypass: default_system_proxy_bypass(),
            default_outbound: "Proxy".into(),
            nodes,
            app_rules,
            rewrite_rules,
            mitm: MitmConfig::default(),
            tun: TunConfig::default(),
            chaos: NetworkChaosConfig::default(),
            ui: UiConfig::default(),
            dns: DnsConfig::default(),
            route_rules: Self::default_route_rules(),
            policy_groups: Self::default_policy_groups(),
            subscriptions: Vec::new(),
            rewrite_enabled: true,
            breakpoint_rules: Self::default_breakpoint_rules(),
            modules: Self::default_modules(),
            theme_light: false,
            allow_lan: false,
            ponte_enabled: false,
            ponte_port: default_ponte_port(),
            ponte_token: default_ponte_token(),
            cron_scripts: vec![CronScript {
                id: "cron-heartbeat".into(),
                name: "状态持久化示例".into(),
                enabled: false,
                interval_secs: 300,
                script: r#"const n = Number($persistentStore.read("runs") || "0") + 1; $persistentStore.write(String(n), "runs"); console.log("cron run #" + n);"#.into(),
                script_url: None,
                last_run: String::new(),
                last_output: String::new(),
            }],
            override_enabled: false,
            override_script: String::new(),
            rule_preset: RulePresetProfile::FineGrained,
            ruleset_last_synced: None,
            auto_close_connections_on_switch: true,
            unified_delay: true,
            schema_version: 2,
        }
    }

    pub fn default_modules() -> Vec<SurgeModule> {
        vec![
            SurgeModule {
                id: "mod-adblock".into(),
                name: "广告与跟踪拦截 (AdBlock)".into(),
                description: "屏蔽常见广告域名与跟踪器，提升浏览与 App 打开速度".into(),
                enabled: true,
                rules: vec![
                    RouteRule {
                        id: "m-ad-1".into(),
                        kind: RuleKind::GeoSite,
                        pattern: "category-ads-all".into(),
                        target_outbound: "BLOCK".into(),
                        note: "AdBlock Module".into(),
                        enabled: true,
                        source_id: None,
                    },
                    RouteRule {
                        id: "m-ad-2".into(),
                        kind: RuleKind::DomainKeyword,
                        pattern: "doubleclick".into(),
                        target_outbound: "BLOCK".into(),
                        note: "AdBlock Module".into(),
                        enabled: true,
                        source_id: None,
                    },
                ],
                rewrite_rules: Vec::new(),
                mitm_hostnames: Vec::new(),
                cron_scripts: Vec::new(),
            },
            SurgeModule {
                id: "mod-game-cdn".into(),
                name: "游戏下载 CDN 直连".into(),
                description: "Steam / 战网 / Epic 大文件下载自动走直连，不耗费专线流量".into(),
                enabled: true,
                rules: vec![
                    RouteRule {
                        id: "m-gc-1".into(),
                        kind: RuleKind::DomainKeyword,
                        pattern: "steamcontent".into(),
                        target_outbound: "DIRECT".into(),
                        note: "Game CDN".into(),
                        enabled: true,
                        source_id: None,
                    },
                    RouteRule {
                        id: "m-gc-2".into(),
                        kind: RuleKind::DomainSuffix,
                        pattern: "blzddist1-a.akamaihd.net".into(),
                        target_outbound: "DIRECT".into(),
                        note: "Battle.net CDN".into(),
                        enabled: true,
                        source_id: None,
                    },
                    RouteRule {
                        id: "m-gc-3".into(),
                        kind: RuleKind::DomainSuffix,
                        pattern: "epicgames-download1.akamaized.net".into(),
                        target_outbound: "DIRECT".into(),
                        note: "Epic CDN".into(),
                        enabled: true,
                        source_id: None,
                    },
                ],
                rewrite_rules: Vec::new(),
                mitm_hostnames: Vec::new(),
                cron_scripts: Vec::new(),
            },
            SurgeModule {
                id: "mod-ai".into(),
                name: "AI 服务专线优化".into(),
                description: "OpenAI / Anthropic / Claude 自动分流至 Proxy 策略组".into(),
                enabled: true,
                rules: vec![
                    RouteRule {
                        id: "m-ai-1".into(),
                        kind: RuleKind::DomainSuffix,
                        pattern: "openai.com".into(),
                        target_outbound: "Proxy".into(),
                        note: "AI Module".into(),
                        enabled: true,
                        source_id: None,
                    },
                    RouteRule {
                        id: "m-ai-2".into(),
                        kind: RuleKind::DomainSuffix,
                        pattern: "anthropic.com".into(),
                        target_outbound: "Proxy".into(),
                        note: "AI Module".into(),
                        enabled: true,
                        source_id: None,
                    },
                    RouteRule {
                        id: "m-ai-3".into(),
                        kind: RuleKind::DomainSuffix,
                        pattern: "claude.ai".into(),
                        target_outbound: "Proxy".into(),
                        note: "AI Module".into(),
                        enabled: true,
                        source_id: None,
                    },
                ],
                rewrite_rules: Vec::new(),
                mitm_hostnames: Vec::new(),
                cron_scripts: Vec::new(),
            },
            SurgeModule {
                id: "mod-dev-headers".into(),
                name: "本地开发调试头".into(),
                description: "为发往 127.0.0.1 / localhost 的调试请求自动注入 X-NetPrism-Module 头".into(),
                enabled: false,
                rules: Vec::new(),
                rewrite_rules: vec![RewriteRule {
                    id: "m-rw-dev".into(),
                    name: "Module Dev Header".into(),
                    enabled: true,
                    host_contains: "127.0.0.1".into(),
                    path_contains: String::new(),
                    add_request_headers: vec![("X-NetPrism-Module".into(), "dev".into())],
                    del_request_headers: Vec::new(),
                    add_response_headers: Vec::new(),
                    del_response_headers: Vec::new(),
                    map_local_status: None,
                    map_local_body: None,
                    map_local_content_type: None,
                    map_local_file: None,
                    map_remote_url: None,
                    body_replace_from: None,
                    body_replace_to: None,
                    script: None,
                    script_url: None,
                    url_regex: None,
                    url_redirect: None,
                    url_redirect_status: None,
                    reject: false,
                }],
                mitm_hostnames: Vec::new(),
                cron_scripts: Vec::new(),
            },
        ]
    }

    pub fn default_breakpoint_rules() -> Vec<BreakpointRule> {
        vec![BreakpointRule {
            id: "bp-mock-sample".into(),
            name: "断点示例 (/mock/bp)".into(),
            enabled: false,
            host_contains: String::new(),
            path_contains: "/mock/bp".into(),
            break_request: true,
            break_response: false,
        }]
    }

    /// Returns Core PolicyGroup tags, dynamic region-fastest tags, then enabled Node tags (deduplicated).
    pub fn outbound_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for g in &self.policy_groups {
            if !tags.contains(&g.tag) {
                tags.push(g.tag.clone());
            }
        }
        for (region, _) in self.dynamic_region_groups() {
            let t = region.auto_tag.to_string();
            if !tags.contains(&t) {
                tags.push(t);
            }
        }
        for n in &self.nodes {
            if !self.is_node_source_enabled(n) {
                continue;
            }
            if !tags.contains(&n.tag) {
                tags.push(n.tag.clone());
            }
        }
        tags
    }

    pub fn is_node_source_enabled(&self, node: &ProxyNode) -> bool {
        match node.source_id.as_deref() {
            None => true,
            Some(sid) => self
                .subscriptions
                .iter()
                .find(|s| s.id == sid)
                .map(|s| s.enabled)
                .unwrap_or(true),
        }
    }

    /// Renames (optionally) and repairs every dangling outbound tag across
    /// `default_outbound`, `policy_groups`, `app_rules`, `route_rules`, `modules`, and `nodes[*].detour`.
    pub fn sanitize_references(&mut self, rename: Option<(&str, &str)>) {
        if let Some((old, new)) = rename {
            if !old.is_empty() && !new.is_empty() && old != new {
                if self.default_outbound == old {
                    self.default_outbound = new.to_string();
                }
                for g in &mut self.policy_groups {
                    for m in &mut g.members {
                        if m == old {
                            *m = new.to_string();
                        }
                    }
                    if g.selected == old {
                        g.selected = new.to_string();
                    }
                }
                for ar in &mut self.app_rules {
                    if ar.target_outbound == old {
                        ar.target_outbound = new.to_string();
                    }
                }
                for rr in &mut self.route_rules {
                    if rr.target_outbound == old {
                        rr.target_outbound = new.to_string();
                    }
                }
                for mod_item in &mut self.modules {
                    for rr in &mut mod_item.rules {
                        if rr.target_outbound == old {
                            rr.target_outbound = new.to_string();
                        }
                    }
                }
                for n in &mut self.nodes {
                    if n.detour.as_deref() == Some(old) {
                        n.detour = Some(new.to_string());
                    }
                }
            }
        }

        let mut valid_targets: std::collections::HashSet<String> = std::collections::HashSet::new();
        valid_targets.insert("DIRECT".to_string());
        valid_targets.insert("BLOCK".to_string());
        for g in &self.policy_groups {
            valid_targets.insert(g.tag.clone());
        }
        for (region, _) in self.dynamic_region_groups() {
            valid_targets.insert(region.auto_tag.to_string());
        }
        for n in &self.nodes {
            if self.is_node_source_enabled(n) && !is_info_dummy_node(&n.tag) {
                valid_targets.insert(n.tag.clone());
            }
        }
        let fallback_target = if valid_targets.contains("Proxy") {
            "Proxy".to_string()
        } else {
            "DIRECT".to_string()
        };

        if !valid_targets.contains(&self.default_outbound) || self.default_outbound == "BLOCK" {
            self.default_outbound = fallback_target.clone();
        }
        for g in &mut self.policy_groups {
            let mut seen = std::collections::HashSet::new();
            g.members.retain(|m| {
                m != "BLOCK" && m != &g.tag && valid_targets.contains(m) && seen.insert(m.clone())
            });
            if g.members.is_empty() {
                g.members.push("DIRECT".to_string());
            }
            if !g.members.contains(&g.selected) {
                g.selected = g.members[0].clone();
            }
        }
        for ar in &mut self.app_rules {
            if !valid_targets.contains(&ar.target_outbound) {
                ar.target_outbound = fallback_target.clone();
            }
        }
        for rr in &mut self.route_rules {
            if !valid_targets.contains(&rr.target_outbound) {
                rr.target_outbound = fallback_target.clone();
            }
        }
        for mod_item in &mut self.modules {
            for rr in &mut mod_item.rules {
                if !valid_targets.contains(&rr.target_outbound) {
                    rr.target_outbound = fallback_target.clone();
                }
            }
        }
        for n in &mut self.nodes {
            if let Some(dt) = n.detour.as_deref() {
                if dt.trim().is_empty()
                    || dt == n.tag
                    || dt == "BLOCK"
                    || !valid_targets.contains(dt)
                {
                    n.detour = None;
                }
            }
        }
    }

    /// Computes dynamic per-region fastest `url-test` groups from all enabled user nodes.
    pub fn dynamic_region_groups(&self) -> Vec<(RegionInfo, Vec<String>)> {
        let order = ["HK", "TW", "SG", "JP", "US", "GB", "KR", "DE", "OTHER"];
        let mut buckets: std::collections::HashMap<&'static str, (RegionInfo, Vec<String>)> =
            std::collections::HashMap::new();
        for n in &self.nodes {
            if matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                || !self.is_node_source_enabled(n)
                || is_info_dummy_node(&n.tag)
            {
                continue;
            }
            let r = infer_node_region(&n.tag);
            let entry = buckets
                .entry(r.code)
                .or_insert_with(|| (r, Vec::new()));
            if !entry.1.contains(&n.tag) {
                entry.1.push(n.tag.clone());
            }
        }
        let mut out = Vec::new();
        for code in order {
            if let Some(pair) = buckets.remove(code) {
                if !pair.1.is_empty() {
                    out.push(pair);
                }
            }
        }
        out
    }

    /// Returns curated built-in routing rules for the requested scenario preset.
    pub fn rules_for_preset(preset: RulePresetProfile) -> Vec<RouteRule> {
        match preset {
            RulePresetProfile::FineGrained => vec![
                RouteRule { id: "rr-pre-ads".into(), kind: RuleKind::GeoSite, pattern: "category-ads-all".into(), target_outbound: "BLOCK".into(), note: "广告与跟踪拦截".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-private".into(), kind: RuleKind::GeoIp, pattern: "private".into(), target_outbound: "DIRECT".into(), note: "局域网 / Docker / Tailscale 直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-ssh".into(), kind: RuleKind::Port, pattern: "22".into(), target_outbound: "DIRECT".into(), note: "SSH 默认直连防死锁".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-openai".into(), kind: RuleKind::GeoSite, pattern: "openai".into(), target_outbound: "Proxy".into(), note: "OpenAI / ChatGPT".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-claude".into(), kind: RuleKind::GeoSite, pattern: "anthropic".into(), target_outbound: "Proxy".into(), note: "Claude / Anthropic".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-gemini".into(), kind: RuleKind::GeoSite, pattern: "google-gemini".into(), target_outbound: "Proxy".into(), note: "Google Gemini AI".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-tiktok".into(), kind: RuleKind::GeoSite, pattern: "tiktok".into(), target_outbound: "Proxy".into(), note: "TikTok 浏览器与视频分流".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-youtube".into(), kind: RuleKind::GeoSite, pattern: "youtube".into(), target_outbound: "Proxy".into(), note: "YouTube 视频与流媒体".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-netflix".into(), kind: RuleKind::GeoSite, pattern: "netflix".into(), target_outbound: "Proxy".into(), note: "Netflix 流媒体".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-disney".into(), kind: RuleKind::GeoSite, pattern: "disney".into(), target_outbound: "Proxy".into(), note: "Disney+ 流媒体".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-spotify".into(), kind: RuleKind::GeoSite, pattern: "spotify".into(), target_outbound: "Proxy".into(), note: "Spotify 音乐".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-telegram".into(), kind: RuleKind::GeoSite, pattern: "telegram".into(), target_outbound: "Proxy".into(), note: "Telegram 即时通讯".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-twitter".into(), kind: RuleKind::GeoSite, pattern: "twitter".into(), target_outbound: "Proxy".into(), note: "X / Twitter".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-github".into(), kind: RuleKind::GeoSite, pattern: "github".into(), target_outbound: "Proxy".into(), note: "GitHub 代码与 Release".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-google".into(), kind: RuleKind::GeoSite, pattern: "google".into(), target_outbound: "Proxy".into(), note: "Google 搜索 / Gmail / Drive".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-apple".into(), kind: RuleKind::GeoSite, pattern: "apple".into(), target_outbound: "DIRECT".into(), note: "Apple 服务直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-ms".into(), kind: RuleKind::GeoSite, pattern: "microsoft".into(), target_outbound: "DIRECT".into(), note: "Microsoft / Office".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-steam".into(), kind: RuleKind::GeoSite, pattern: "steam".into(), target_outbound: "Proxy".into(), note: "Steam 商店与社区".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-gs-cn".into(), kind: RuleKind::GeoSite, pattern: "cn".into(), target_outbound: "DIRECT".into(), note: "中国大陆常见站点直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-gi-cn".into(), kind: RuleKind::GeoIp, pattern: "cn".into(), target_outbound: "DIRECT".into(), note: "中国大陆 IP 直连".into(), enabled: true, source_id: None },
            ],
            RulePresetProfile::GlobalDirectCn => vec![
                RouteRule { id: "rr-pre-private".into(), kind: RuleKind::GeoIp, pattern: "private".into(), target_outbound: "DIRECT".into(), note: "局域网 / Docker / Tailscale 直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-ssh".into(), kind: RuleKind::Port, pattern: "22".into(), target_outbound: "DIRECT".into(), note: "SSH 默认直连防死锁".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-gs-cn".into(), kind: RuleKind::GeoSite, pattern: "cn".into(), target_outbound: "DIRECT".into(), note: "中国大陆常见站点直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-gi-cn".into(), kind: RuleKind::GeoIp, pattern: "cn".into(), target_outbound: "DIRECT".into(), note: "中国大陆 IP 直连".into(), enabled: true, source_id: None },
            ],
            RulePresetProfile::Minimal => vec![
                RouteRule { id: "rr-pre-private".into(), kind: RuleKind::GeoIp, pattern: "private".into(), target_outbound: "DIRECT".into(), note: "局域网 / Docker / Tailscale 直连".into(), enabled: true, source_id: None },
                RouteRule { id: "rr-pre-ssh".into(), kind: RuleKind::Port, pattern: "22".into(), target_outbound: "DIRECT".into(), note: "SSH 默认直连防死锁".into(), enabled: true, source_id: None },
            ],
        }
    }

    pub fn builtin_practical_rules() -> Vec<RouteRule> {
        Self::rules_for_preset(RulePresetProfile::FineGrained)
    }

    /// Clean default configuration for real end users (zero fake demo nodes/modules/mocks, practical built-in rules).
    pub fn clean_default() -> Self {
        let mut dns = DnsConfig::default();
        dns.hosts.clear();

        Self {
            proxy_enabled: false,
            mode: ProxyMode::Rule,
            inbound_mode: InboundMode::SystemProxy,
            mixed_port: 7890,
            clash_api_port: default_clash_api_port(),
            url_test_url: default_url_test_url(),
            system_proxy_bypass: default_system_proxy_bypass(),
            default_outbound: "Proxy".into(),
            nodes: vec![ProxyNode::direct(), ProxyNode::block()],
            app_rules: Vec::new(),
            rewrite_rules: Vec::new(),
            mitm: MitmConfig::default(),
            tun: TunConfig::default(),
            chaos: NetworkChaosConfig::default(),
            ui: UiConfig::default(),
            dns,
            route_rules: Self::builtin_practical_rules(),
            policy_groups: vec![
                PolicyGroup {
                    id: "grp-proxy".into(),
                    tag: "Proxy".into(),
                    kind: PolicyGroupKind::Select,
                    members: vec!["Auto".into(), "DIRECT".into()],
                    selected: "Auto".into(),
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
                PolicyGroup {
                    id: "grp-auto".into(),
                    tag: "Auto".into(),
                    kind: PolicyGroupKind::UrlTest,
                    members: vec!["DIRECT".into()],
                    selected: "DIRECT".into(),
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
            ],
            subscriptions: Vec::new(),
            rewrite_enabled: false,
            breakpoint_rules: Vec::new(),
            modules: Vec::new(),
            theme_light: false,
            allow_lan: false,
            ponte_enabled: false,
            ponte_port: default_ponte_port(),
            ponte_token: default_ponte_token(),
            cron_scripts: Vec::new(),
            override_enabled: false,
            override_script: String::new(),
            rule_preset: RulePresetProfile::FineGrained,
            ruleset_last_synced: None,
            auto_close_connections_on_switch: true,
            unified_delay: true,
            schema_version: 2,
        }
    }

    /// Detects an unmodified v0 sample/demo config created by earlier builds so it can auto-clean.
    pub fn is_unmodified_demo(&self) -> bool {
        let non_builtin: Vec<&ProxyNode> = self
            .nodes
            .iter()
            .filter(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block))
            .collect();
        let all_demo_nodes = !non_builtin.is_empty()
            && non_builtin.iter().all(|n| n.server.ends_with(".example.net"));
        let has_demo_game = self.app_rules.iter().any(|r| r.id == "rule-game-a");
        let has_demo_rw = self.rewrite_rules.iter().any(|r| r.id == "rw-mock-config");
        all_demo_nodes && has_demo_game && has_demo_rw && self.default_outbound == "Proxy"
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let mut config: Self = match std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
        {
            Some(c) => c,
            None => {
                let bak = backup_path_for(path);
                let bak_content = std::fs::read_to_string(&bak)?;
                let recovered: Self = serde_json::from_str(&bak_content)?;
                eprintln!(
                    "[netprism-core] recovered config from backup {} after primary {} failed to load",
                    bak.display(),
                    path.display()
                );
                let _ = write_file_atomic_with_backup(path, &bak_content);
                recovered
            }
        };
        if config.is_unmodified_demo() {
            let clean = Self::clean_default();
            let _ = clean.save_to_file(path);
            return Ok(clean);
        }

        // Unconditionally purge legacy demo nodes (`*.example.net`) and demo policy groups
        // even when real subscriptions have already been imported (fixes `invalid public_key` crashes!).
        let mut purged_tags = std::collections::HashSet::new();
        config.nodes.retain(|n| {
            let is_legacy_demo = !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                && (n.server.ends_with(".example.net")
                    || matches!(n.id.as_str(), "node-jp-hy2" | "node-sg-vless" | "node-us-trojan"));
            if is_legacy_demo {
                purged_tags.insert(n.tag.clone());
                false
            } else {
                true
            }
        });
        config.policy_groups.retain(|g| {
            let is_legacy_grp = matches!(g.tag.as_str(), "Game-Lines" | "Auto-Fastest")
                || (g.id == "grp-game" && g.tag == "Game-Lines");
            if is_legacy_grp {
                purged_tags.insert(g.tag.clone());
                false
            } else {
                true
            }
        });
        // Auto-infer line-type & ISP badges on nodes that don't have them yet.
        for n in &mut config.nodes {
            if !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                && (n.ip_type.is_none() || n.isp_org.is_none())
            {
                let (it, isp) = infer_node_line_tags(&n.tag, &n.server);
                if n.ip_type.is_none() {
                    n.ip_type = it;
                }
                if n.isp_org.is_none() {
                    n.isp_org = isp;
                }
            }
        }
        // Fix any dangling references to purged demo nodes/groups.
        if !purged_tags.is_empty() {
            if purged_tags.contains(&config.default_outbound) {
                config.default_outbound = "Proxy".into();
            }
            for rr in &mut config.route_rules {
                if purged_tags.contains(&rr.target_outbound) {
                    rr.target_outbound = "Proxy".into();
                }
            }
            for ar in &mut config.app_rules {
                if purged_tags.contains(&ar.target_outbound) {
                    ar.target_outbound = "Proxy".into();
                }
            }
            for g in &mut config.policy_groups {
                g.members.retain(|m| !purged_tags.contains(m));
                if purged_tags.contains(&g.selected) {
                    g.selected = g.members.first().cloned().unwrap_or_else(|| "DIRECT".into());
                }
            }
        }

        // Ensure the 2 core groups (`Proxy` and `Auto`) exist cleanly.
        if !config.policy_groups.iter().any(|g| g.tag == "Proxy") {
            config.policy_groups.insert(
                0,
                PolicyGroup {
                    id: "grp-proxy".into(),
                    tag: "Proxy".into(),
                    kind: PolicyGroupKind::Select,
                    members: vec!["Auto".into(), "DIRECT".into()],
                    selected: "Auto".into(),
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
            );
        }
        if !config.policy_groups.iter().any(|g| g.tag == "Auto") {
            config.policy_groups.insert(
                1,
                PolicyGroup {
                    id: "grp-auto".into(),
                    tag: "Auto".into(),
                    kind: PolicyGroupKind::UrlTest,
                    members: vec!["DIRECT".into()],
                    selected: "DIRECT".into(),
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
            );
        }
        if config.dns.local_dns.is_empty() {
            config.dns = DnsConfig::default();
            config.dns.hosts.clear();
        }
        // Auto-merge essential geek Fake-IP exclusions into existing saved profiles.
        for must_exclude in ["orb.local", "ts.net", "internal", "home.arpa", "time.apple.com"] {
            if !config
                .dns
                .fake_ip_exclude
                .iter()
                .any(|e| e.eq_ignore_ascii_case(must_exclude))
            {
                config.dns.fake_ip_exclude.push(must_exclude.into());
            }
        }
        // Keep legacy `theme_light` synced and ensure all sidebar menu keys exist.
        if config.theme_light && config.ui.theme_preset == ThemePreset::SurgeCarbon {
            config.ui.theme_preset = ThemePreset::SurgeLight;
        }
        for default_item in default_sidebar_items() {
            if !config
                .ui
                .sidebar_items
                .iter()
                .any(|it| it.key == default_item.key)
            {
                config.ui.sidebar_items.push(default_item);
            }
        }
        if config.ui.tray_tiles.is_empty() {
            config.ui.tray_tiles = default_tray_tiles();
        }
        if config.clash_api_port == 0 {
            config.clash_api_port = default_clash_api_port();
        }
        if config.url_test_url.trim().is_empty() {
            config.url_test_url = default_url_test_url();
        }
        if config.system_proxy_bypass.is_empty() {
            config.system_proxy_bypass = default_system_proxy_bypass();
        }
        // Auto-upgrade old remote-srs default rule sets (which block startup if GitHub is unreachable)
        // to the instant-start local built-in rules when user hasn't customized them.
        let is_old_default_rules = !config.route_rules.is_empty()
            && config.route_rules.iter().all(|r| {
                r.source_id.is_none()
                    && (r.id.starts_with("rr-gs-")
                        || r.id.starts_with("rr-gi-")
                        || r.id.starts_with("rr-lan-")
                        || r.id == "rr-port-ssh")
            });
        if is_old_default_rules {
            config.route_rules = Self::builtin_practical_rules();
        }

        // One-time v1 -> v2 clean migration: strip legacy airport/demo policy groups (e.g. 自动选择,
        // 故障转移, Game-Lines, Auto-Fastest), dummy info nodes, and pre-filled demo clutter while
        // preserving real user nodes and subscriptions.
        let mut migrated = false;
        if config.schema_version < 2 {
            let prev_proxy_selected = config
                .policy_groups
                .iter()
                .find(|g| g.tag == "Proxy")
                .map(|g| g.selected.clone());

            config.nodes.retain(|n| {
                matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                    || !is_info_dummy_node(&n.tag)
            });

            let enabled_node_tags: Vec<String> = config
                .nodes
                .iter()
                .filter(|n| {
                    !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                        && config.is_node_source_enabled(n)
                })
                .map(|n| n.tag.clone())
                .collect();

            let mut proxy_members: Vec<String> = vec!["Auto".into()];
            for (region, _) in config.dynamic_region_groups() {
                let rt = region.auto_tag.to_string();
                if !proxy_members.contains(&rt) {
                    proxy_members.push(rt);
                }
            }
            for nt in &enabled_node_tags {
                if !proxy_members.contains(nt) {
                    proxy_members.push(nt.clone());
                }
            }
            proxy_members.push("DIRECT".into());

            let auto_members = if enabled_node_tags.is_empty() {
                vec!["DIRECT".into()]
            } else {
                enabled_node_tags.clone()
            };

            let proxy_selected = prev_proxy_selected
                .filter(|s| proxy_members.contains(s))
                .unwrap_or_else(|| "Auto".into());

            config.policy_groups = vec![
                PolicyGroup {
                    id: "grp-proxy".into(),
                    tag: "Proxy".into(),
                    kind: PolicyGroupKind::Select,
                    members: proxy_members,
                    selected: proxy_selected,
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
                PolicyGroup {
                    id: "grp-auto".into(),
                    tag: "Auto".into(),
                    kind: PolicyGroupKind::UrlTest,
                    members: auto_members.clone(),
                    selected: auto_members[0].clone(),
                    test_url: default_test_url(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: default_group_interval_secs(),
                    tolerance_ms: default_group_tolerance_ms(),
                },
            ];

            config.modules.retain(|m| {
                !matches!(
                    m.id.as_str(),
                    "mod-adblock" | "mod-game-cdn" | "mod-ai" | "mod-dev-headers"
                )
            });
            config.rewrite_rules.retain(|r| {
                !matches!(r.id.as_str(), "rw-mock-config" | "rw-debug-header" | "rw-resp-hdr")
                    && r.path_contains != "/mock/config"
            });
            config.cron_scripts.retain(|c| c.id != "cron-heartbeat");
            if config.rewrite_rules.is_empty() {
                config.rewrite_enabled = false;
            }
            config
                .breakpoint_rules
                .retain(|b| b.id != "bp-mock-sample");
            config
                .app_rules
                .retain(|a| !matches!(a.id.as_str(), "rule-game-a" | "rule-game-b"));
            config
                .dns
                .hosts
                .retain(|h| !h.domain.trim().eq_ignore_ascii_case("dev.local"));
            if config.route_rules.iter().any(|r| r.source_id.is_some())
                || config.route_rules.len() > 80
            {
                config.route_rules = Self::rules_for_preset(config.rule_preset);
            }
            config.sanitize_references(None);
            config.schema_version = 2;
            migrated = true;
        }

        // Always keep urltest/fallback interval <= idle_timeout safe for sing-box 1.12+.
        for g in &mut config.policy_groups {
            g.interval_secs = g.interval_secs.clamp(30, 1800);
        }
        // Ensure new `exit_lab` sidebar item appears right after `overview` for existing configs.
        if !config.ui.sidebar_items.iter().any(|s| s.key == "exit_lab") {
            let pos = config
                .ui
                .sidebar_items
                .iter()
                .position(|s| s.key == "overview")
                .map(|i| i + 1)
                .unwrap_or(0);
            config.ui.sidebar_items.insert(
                pos,
                SidebarMenuItem {
                    key: "exit_lab".to_string(),
                    visible: true,
                },
            );
            migrated = true;
        }
        if migrated {
            let _ = config.save_to_file(path);
        }
        Ok(config)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        write_file_atomic_with_backup(path, &json)
    }
}

fn backup_path_for(path: &Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    path.with_file_name(name)
}

fn temp_path_for(path: &Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Atomically persists a JSON file using write -> `sync_all` -> backup copy -> rename,
/// preventing truncated/corrupted configs on sudden crash or power loss.
pub fn write_file_atomic_with_backup(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = temp_path_for(path);
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);

    if path.exists() {
        // Only rotate the existing primary file into `.bak` if it is non-empty and valid UTF-8/JSON.
        if let Ok(existing) = std::fs::read_to_string(path) {
            if !existing.trim().is_empty()
                && serde_json::from_str::<serde_json::Value>(&existing).is_ok()
            {
                let _ = std::fs::copy(path, backup_path_for(path));
            }
        }
    }

    if let Err(err) = std::fs::rename(&tmp, path) {
        // Windows cannot always atomically rename over an existing target depending on FS/flags.
        if cfg!(windows) && path.exists() {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        } else {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    Ok(())
}

fn load_json_with_backup<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(val) = serde_json::from_str::<T>(&raw) {
            return Some(val);
        }
    }
    let bak = backup_path_for(path);
    let raw = std::fs::read_to_string(&bak).ok()?;
    let val = serde_json::from_str::<T>(&raw).ok()?;
    eprintln!(
        "[netprism-core] recovered JSON state from backup {} after primary {} failed",
        bak.display(),
        path.display()
    );
    let _ = write_file_atomic_with_backup(path, &raw);
    Some(val)
}

fn collect_eval_valid_targets(config: &AppConfig) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    set.insert("DIRECT".to_string());
    set.insert("BLOCK".to_string());
    for g in &config.policy_groups {
        set.insert(g.tag.clone());
    }
    for (r, _) in config.dynamic_region_groups() {
        set.insert(r.auto_tag.to_string());
    }
    for n in &config.nodes {
        if config.is_node_source_enabled(n) && !is_info_dummy_node(&n.tag) {
            set.insert(n.tag.clone());
        }
    }
    set
}

fn validate_eval_outbound(
    target: &str,
    valid: &std::collections::HashSet<String>,
    fallback: &str,
) -> String {
    if valid.contains(target) {
        target.to_string()
    } else {
        fallback.to_string()
    }
}

fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{}", suffix))
}

fn host_matches_any_suffix(host: &str, list: &[&str]) -> bool {
    list.iter().any(|s| host_matches_suffix(host, s))
}

/// Evaluates which rule, outbound, and policy chain matches a domain, IPv4/IPv6, or app query,
/// optionally attributing the request to an owning OS process name first.
pub fn evaluate_route_with_process(
    config: &AppConfig,
    host: &str,
    process: Option<&str>,
) -> RuleEvalResult {
    let valid_targets = collect_eval_valid_targets(config);
    let final_out = validate_eval_outbound(&config.default_outbound, &valid_targets, "DIRECT");
    if config.mode == ProxyMode::Rule {
        let host_only = strip_query_port(host);
        if config.tun.direct_private_ip {
            if let Ok(ip) = host_only.parse::<std::net::IpAddr>() {
                if is_private_ip(ip) {
                    return RuleEvalResult {
                        query: host.to_string(),
                        matched_kind: "GEOIP".into(),
                        matched_pattern: "private".into(),
                        rule_index: None,
                        resolved_chain: vec!["DIRECT".into()],
                        outbound: "DIRECT".into(),
                        mitm_intercepted: false,
                    };
                }
            }
        }
        if let Some(proc_name) = process.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let p_lower = proc_name.to_ascii_lowercase();
            let resolve_chain = |start: &str| -> Vec<String> {
                let mut chain = vec![start.to_string()];
                let mut cur = start.to_string();
                for _ in 0..8 {
                    if let Some(grp) = config.policy_groups.iter().find(|g| g.tag == cur) {
                        let next = grp.selected.clone();
                        if chain.contains(&next) {
                            break;
                        }
                        chain.push(next.clone());
                        cur = next;
                    } else {
                        break;
                    }
                }
                chain
            };
            for (idx, ar) in config.app_rules.iter().enumerate().filter(|(_, r)| r.enabled) {
                let matched = ar.display_name.to_ascii_lowercase() == p_lower
                    || matcher_hits(&ar.matcher, &p_lower)
                    || ar.extra_matchers.iter().any(|m| matcher_hits(m, &p_lower));
                if matched {
                    let out = validate_eval_outbound(&ar.target_outbound, &valid_targets, &final_out);
                    return RuleEvalResult {
                        query: format!("{} ({})", host, proc_name),
                        matched_kind: "APP".into(),
                        matched_pattern: format!("{} [{}]", ar.display_name, proc_name),
                        rule_index: Some(idx + 1),
                        resolved_chain: resolve_chain(&out),
                        outbound: out,
                        mitm_intercepted: config.mitm.enabled && ar.mitm_enabled,
                    };
                }
            }
        }
    }
    evaluate_route(config, host)
}

fn strip_query_port(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p)) = s.rsplit_once(':') {
            if p.parse::<u16>().is_ok() {
                return h;
            }
        }
    }
    s
}

/// Evaluates which rule, outbound, and policy chain matches a domain, IPv4/IPv6, or app query.
pub fn evaluate_route(config: &AppConfig, raw_query: &str) -> RuleEvalResult {
    let query = raw_query.trim().to_string();
    let q_lower = query.to_ascii_lowercase();
    let host_lower = strip_query_port(&q_lower);
    let valid_targets = collect_eval_valid_targets(config);
    let final_out = validate_eval_outbound(&config.default_outbound, &valid_targets, "DIRECT");

    let resolve_chain = |start: &str| -> Vec<String> {
        let mut chain = vec![start.to_string()];
        let mut cur = start.to_string();
        for _ in 0..8 {
            if let Some(grp) = config.policy_groups.iter().find(|g| g.tag == cur) {
                let next = grp.selected.clone();
                if chain.contains(&next) {
                    break;
                }
                chain.push(next.clone());
                cur = next;
            } else {
                break;
            }
        }
        chain
    };

    if config.mode == ProxyMode::Direct {
        return RuleEvalResult {
            query,
            matched_kind: "MODE".into(),
            matched_pattern: "全局直连模式".into(),
            rule_index: None,
            outbound: "DIRECT".into(),
            resolved_chain: vec!["DIRECT".into()],
            mitm_intercepted: false,
        };
    }

    if config.mode == ProxyMode::Global {
        return RuleEvalResult {
            query,
            matched_kind: "MODE".into(),
            matched_pattern: "全局代理模式".into(),
            rule_index: None,
            resolved_chain: resolve_chain(&final_out),
            outbound: final_out,
            mitm_intercepted: false,
        };
    }

    let parsed_ip = host_lower.parse::<std::net::IpAddr>().ok();
    if config.tun.direct_private_ip {
        if let Some(ip) = parsed_ip {
            if is_private_ip(ip) {
                return RuleEvalResult {
                    query,
                    matched_kind: "GEOIP".into(),
                    matched_pattern: "private".into(),
                    rule_index: None,
                    resolved_chain: vec!["DIRECT".into()],
                    outbound: "DIRECT".into(),
                    mitm_intercepted: false,
                };
            }
        }
    }

    // 1. Check enabled App/Game rules (display name, primary matcher, extra matchers).
    for (idx, ar) in config.app_rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        let matched = ar.display_name.to_ascii_lowercase() == q_lower
            || matcher_hits(&ar.matcher, &q_lower)
            || ar.extra_matchers.iter().any(|m| matcher_hits(m, &q_lower));
        if matched && !q_lower.is_empty() {
            let out = validate_eval_outbound(&ar.target_outbound, &valid_targets, &final_out);
            return RuleEvalResult {
                query,
                matched_kind: "APP".into(),
                matched_pattern: ar.display_name.clone(),
                rule_index: Some(idx + 1),
                resolved_chain: resolve_chain(&out),
                outbound: out,
                mitm_intercepted: config.mitm.enabled && ar.mitm_enabled,
            };
        }
    }

    // 2. Check rules contributed by enabled Surge Modules.
    for module in config.modules.iter().filter(|m| m.enabled) {
        for (idx, rr) in module.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
            let p = rr.pattern.trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if route_rule_hits(rr.kind, &p, &q_lower, host_lower, parsed_ip) {
                let out = validate_eval_outbound(&rr.target_outbound, &valid_targets, &final_out);
                return RuleEvalResult {
                    query,
                    matched_kind: "MODULE".into(),
                    matched_pattern: format!("{} ({})", module.name, rr.pattern),
                    rule_index: Some(idx + 1),
                    resolved_chain: resolve_chain(&out),
                    outbound: out,
                    mitm_intercepted: false,
                };
            }
        }
    }

    // 3. Check enabled Domain / IP / Geo rules in priority order.
    for (idx, rr) in config.route_rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        let p = rr.pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if route_rule_hits(rr.kind, &p, &q_lower, host_lower, parsed_ip) {
            let out = validate_eval_outbound(&rr.target_outbound, &valid_targets, &final_out);
            return RuleEvalResult {
                query,
                matched_kind: rr.kind.badge().into(),
                matched_pattern: rr.pattern.clone(),
                rule_index: Some(idx + 1),
                resolved_chain: resolve_chain(&out),
                outbound: out,
                mitm_intercepted: false,
            };
        }
    }

    RuleEvalResult {
        query,
        matched_kind: "FINAL".into(),
        matched_pattern: "兜底默认出站".into(),
        rule_index: None,
        resolved_chain: resolve_chain(&final_out),
        outbound: final_out,
        mitm_intercepted: false,
    }
}

fn route_rule_hits(
    kind: RuleKind,
    p: &str,
    q_lower: &str,
    host_lower: &str,
    parsed_ip: Option<std::net::IpAddr>,
) -> bool {
    match kind {
        RuleKind::Domain => p
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|item| host_lower == item),
        RuleKind::DomainSuffix => p
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|item| host_matches_suffix(host_lower, item)),
        RuleKind::DomainKeyword => p
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|item| host_lower.contains(item)),
        RuleKind::IpCidr => match parsed_ip {
            Some(ip) => p
                .split(',')
                .map(str::trim)
                .any(|cidr| ip_in_cidr(ip, cidr)),
            None => false,
        },
        RuleKind::Port => {
            let query_port = if let Some(rest) = q_lower.strip_prefix('[') {
                rest.split_once("]:").and_then(|(_, prt)| prt.trim().parse::<u16>().ok())
            } else {
                q_lower
                    .rsplit_once(':')
                    .and_then(|(_, prt)| prt.trim().parse::<u16>().ok())
                    .or_else(|| q_lower.trim().parse::<u16>().ok())
            };
            match query_port {
                Some(qp) => p
                    .split(',')
                    .filter_map(|s| s.trim().parse::<u16>().ok())
                    .any(|rp| rp == qp),
                None => false,
            }
        }
        RuleKind::GeoSite => {
            host_lower == p
                || match p {
                    "google" => host_matches_any_suffix(
                        host_lower,
                        &["google.com", "googleapis.com", "gstatic.com", "gmail.com", "googleusercontent.com", "g.co"],
                    ),
                    "youtube" => host_matches_any_suffix(
                        host_lower,
                        &["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com"],
                    ),
                    "tiktok" => host_matches_any_suffix(
                        host_lower,
                        &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com", "ibytedtos.com", "musical.ly"],
                    ),
                    "google-gemini" => host_matches_any_suffix(
                        host_lower,
                        &["gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"],
                    ),
                    "disney" => host_matches_any_suffix(
                        host_lower,
                        &["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
                    ),
                    "spotify" => host_matches_any_suffix(
                        host_lower,
                        &["spotify.com", "scdn.co", "spoti.fi"],
                    ),
                    "steam" => host_matches_any_suffix(
                        host_lower,
                        &["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamgames.com"],
                    ),
                    "openai" => host_matches_any_suffix(
                        host_lower,
                        &["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
                    ),
                    "anthropic" => host_matches_any_suffix(
                        host_lower,
                        &["anthropic.com", "claude.ai", "claude.com"],
                    ),
                    "github" => host_matches_any_suffix(
                        host_lower,
                        &["github.com", "githubusercontent.com", "githubassets.com", "ghcr.io", "github.io"],
                    ),
                    "telegram" => host_matches_any_suffix(
                        host_lower,
                        &["telegram.org", "t.me", "telegra.ph", "tdesktop.com"],
                    ),
                    "netflix" => host_matches_any_suffix(
                        host_lower,
                        &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"],
                    ),
                    "twitter" => host_matches_any_suffix(
                        host_lower,
                        &["x.com", "twitter.com", "twimg.com", "t.co"],
                    ),
                    "apple" => host_matches_any_suffix(
                        host_lower,
                        &["apple.com", "icloud.com", "mzstatic.com", "aaplimg.com"],
                    ),
                    "microsoft" => host_matches_any_suffix(
                        host_lower,
                        &["microsoft.com", "windows.com", "office.com", "live.com", "outlook.com", "microsoftonline.com"],
                    ),
                    "category-ads-all" => host_matches_any_suffix(
                        host_lower,
                        &["doubleclick.net", "googlesyndication.com", "googleadservices.com", "adsrvr.org", "adservice.google.com"],
                    ),
                    "cn" => host_matches_any_suffix(
                        host_lower,
                        &["cn", "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "tmall.com", "jd.com", "alipay.com", "bilibili.com", "zhihu.com", "163.com", "douyin.com", "bytedance.com", "xiaohongshu.com", "mi.com", "aliyun.com", "weibo.com"],
                    ),
                    _ => false,
                }
        }
        RuleKind::ProcessName => p
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|item| q_lower == item),
        RuleKind::RuleSet => false,
        RuleKind::GeoIp => {
            q_lower == p
                || (matches!(p, "private" | "lan")
                    && parsed_ip.map(is_private_ip).unwrap_or(false))
        }
    }
}

fn matcher_hits(matcher: &AppMatcher, q_lower: &str) -> bool {
    if q_lower.is_empty() {
        return false;
    }
    let val = matcher.value().trim().to_ascii_lowercase();
    if val.is_empty() {
        return false;
    }
    match matcher {
        AppMatcher::ProcessName(_) | AppMatcher::ProcessPath(_) => val == q_lower,
        AppMatcher::DirectoryPrefix(_) => {
            let trimmed = val.trim_end_matches(['/', '\\']);
            q_lower == trimmed
                || q_lower.starts_with(&format!("{}/", trimmed))
                || q_lower.starts_with(&format!("{}\\", trimmed))
        }
    }
}

fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    match (ip, ip_str.trim().parse::<std::net::IpAddr>(), prefix_str.trim().parse::<u32>()) {
        (std::net::IpAddr::V4(target), Ok(std::net::IpAddr::V4(net)), Ok(prefix)) if prefix <= 32 => {
            let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
            (u32::from(target) & mask) == (u32::from(net) & mask)
        }
        (std::net::IpAddr::V6(target), Ok(std::net::IpAddr::V6(net)), Ok(prefix)) if prefix <= 128 => {
            let mask = if prefix == 0 { 0 } else { (!0u128) << (128 - prefix) };
            (u128::from(target) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_corrupted_primary_falls_back_to_bak() {
        let dir = std::env::temp_dir().join(format!("netprism-atomic-test-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.json");
        let mut cfg1 = AppConfig::clean_default();
        cfg1.mixed_port = 7891;
        cfg1.save_to_file(&cfg_path).unwrap();

        // Second save should rotate cfg1 into config.json.bak.
        let mut cfg2 = cfg1.clone();
        cfg2.mixed_port = 7892;
        cfg2.save_to_file(&cfg_path).unwrap();
        assert!(backup_path_for(&cfg_path).exists());

        // Corrupt primary config.json and ensure recovery falls back to .bak (port 7891)
        // and restores primary file.
        std::fs::write(&cfg_path, "{corrupted json").unwrap();
        let recovered = AppConfig::load_from_file(&cfg_path).unwrap();
        assert_eq!(recovered.mixed_port, 7891);
        let reloaded = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(serde_json::from_str::<AppConfig>(&reloaded).is_ok());

        // Verify ProfileStore atomic save & .bak recovery as well.
        let mut store = ProfileStore::load_or_init(&dir);
        store.profiles.push(ProfileEntry {
            id: "work".into(),
            name: "办公".into(),
            file_name: "profile-work.json".into(),
        });
        store.save(&dir).unwrap();
        store.active_id = "work".into();
        store.save(&dir).unwrap();
        std::fs::write(ProfileStore::index_path(&dir), "not-json").unwrap();
        let store_rec = ProfileStore::load_or_init(&dir);
        assert_eq!(store_rec.profiles.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locale_serde_default_and_tag_parsing() {
        // Legacy JSON without `locale` field must default cleanly to Auto.
        let legacy = r#"{"theme_preset":"surge_carbon"}"#;
        let ui: UiConfig = serde_json::from_str(legacy).unwrap();
        assert_eq!(ui.locale, AppLocale::Auto);

        for loc in AppLocale::all() {
            let json = serde_json::to_string(&loc).unwrap();
            let back: AppLocale = serde_json::from_str(&json).unwrap();
            assert_eq!(back, loc);
        }

        assert_eq!(parse_locale_tag("zh_CN.UTF-8"), Some(ResolvedLocale::ZhCn));
        assert_eq!(parse_locale_tag("zh-Hans-CN"), Some(ResolvedLocale::ZhCn));
        assert_eq!(parse_locale_tag("zh_TW.UTF-8"), Some(ResolvedLocale::ZhTw));
        assert_eq!(parse_locale_tag("zh-Hant-HK"), Some(ResolvedLocale::ZhTw));
        assert_eq!(parse_locale_tag("en_US.UTF-8"), Some(ResolvedLocale::EnUs));
        assert_eq!(parse_locale_tag("ja_JP.UTF-8"), Some(ResolvedLocale::JaJp));
        assert_eq!(parse_locale_tag("C"), None);
        assert_eq!(parse_locale_tag("POSIX"), None);
    }

    #[test]
    fn region_line_tags_dummy_filter_ansi_and_legacy_purge() {
        assert_eq!(infer_node_region("🇸🇬 新加坡高速01|BGP").code, "SG");
        assert_eq!(infer_node_region("🇭🇰 香港HKT家宽").auto_tag, "🇭🇰 香港 · 自动最快");
        assert_eq!(infer_node_region("日本专线02|IEPL").code, "JP");
        assert_eq!(infer_node_region("美国洛杉矶01").code, "US");
        assert_eq!(infer_node_line_tags("HKT家宽 01", "hk.test"), (Some("家宽".into()), Some("HKT".into())));
        assert_eq!(infer_node_line_tags("日本专线01|IEPL", "jp.test").0, Some("专线".into()));
        assert_eq!(infer_node_line_tags("SG-AWS-01", "sg.amazonaws.com"), (Some("IDC".into()), Some("AWS".into())));
        assert!(is_info_dummy_node("剩余流量：858.22 GB"));
        assert!(is_info_dummy_node("套餐到期：2027-08-06"));
        assert!(!is_info_dummy_node("🇸🇬 新加坡高速01"));
        assert_eq!(strip_ansi_codes("\x1b[31mFATAL\x1b[0m[0000] boom"), "FATAL[0000] boom");

        // Legacy demo node mixed with a real subscription node MUST be purged on load.
        let mut mixed = AppConfig::sample_default();
        let mut real_node = ProxyNode::direct();
        real_node.id = "real-1".into();
        real_node.tag = "SG-Real-01".into();
        real_node.protocol = ProxyProtocol::Trojan;
        real_node.server = "sg.real-airport.com".into();
        real_node.port = 443;
        real_node.password_or_uuid = "secret".into();
        mixed.nodes.push(real_node);
        let dir = std::env::temp_dir().join(format!("netprism-purge-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        mixed.save_to_file(&p).unwrap();
        let loaded = AppConfig::load_from_file(&p).unwrap();
        assert!(loaded.nodes.iter().any(|n| n.tag == "SG-Real-01"));
        assert!(!loaded.nodes.iter().any(|n| n.server.ends_with(".example.net")));
        assert!(!loaded.policy_groups.iter().any(|g| g.tag == "Game-Lines" || g.tag == "Auto-Fastest"));
        assert!(loaded.policy_groups.iter().any(|g| g.tag == "Proxy"));
        assert!(loaded.policy_groups.iter().any(|g| g.tag == "Auto"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_v1_config_stripping_airport_groups_and_demo_clutter() {
        let mut old = AppConfig::sample_default();
        old.schema_version = 0;
        let mut real_node = ProxyNode::direct();
        real_node.id = "real-hk".into();
        real_node.tag = "HK-Real-01".into();
        real_node.protocol = ProxyProtocol::Trojan;
        real_node.server = "hk.real-airport.org".into();
        real_node.port = 443;
        real_node.password_or_uuid = "secret".into();
        old.nodes.push(real_node);
        let mut dummy = ProxyNode::direct();
        dummy.id = "dummy-1".into();
        dummy.tag = "剩余流量：888GB".into();
        dummy.protocol = ProxyProtocol::Trojan;
        dummy.server = "info.real-airport.org".into();
        dummy.port = 443;
        old.nodes.push(dummy);
        old.policy_groups.push(PolicyGroup {
            id: "grp-air-auto".into(),
            tag: "自动选择".into(),
            kind: PolicyGroupKind::UrlTest,
            members: vec!["HK-Real-01".into()],
            selected: "HK-Real-01".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 3600,
            tolerance_ms: 50,
        });
        old.policy_groups.push(PolicyGroup {
            id: "grp-air-fb".into(),
            tag: "故障转移".into(),
            kind: PolicyGroupKind::Fallback,
            members: vec!["HK-Real-01".into()],
            selected: "HK-Real-01".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 3600,
            tolerance_ms: 50,
        });
        old.rewrite_enabled = true;

        let dir = std::env::temp_dir().join(format!("netprism-v2-mig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        old.save_to_file(&p).unwrap();

        let loaded = AppConfig::load_from_file(&p).unwrap();
        assert_eq!(loaded.schema_version, 2);
        assert_eq!(loaded.policy_groups.len(), 2);
        assert!(loaded.policy_groups.iter().any(|g| g.tag == "Proxy"));
        assert!(loaded.policy_groups.iter().any(|g| g.tag == "Auto"));
        assert!(!loaded.policy_groups.iter().any(|g| g.tag == "自动选择" || g.tag == "故障转移"));
        assert!(loaded.modules.is_empty());
        assert!(loaded.rewrite_rules.is_empty());
        assert!(!loaded.rewrite_enabled);
        assert!(loaded.breakpoint_rules.is_empty());
        assert!(loaded.dns.hosts.is_empty());
        assert!(loaded.nodes.iter().any(|n| n.tag == "HK-Real-01"));
        assert!(!loaded.nodes.iter().any(|n| n.tag.contains("剩余流量")));
        let proxy_g = loaded.policy_groups.iter().find(|g| g.tag == "Proxy").unwrap();
        assert!(proxy_g.members.contains(&"HK-Real-01".to_string()));
        let auto_g = loaded.policy_groups.iter().find(|g| g.tag == "Auto").unwrap();
        assert!(auto_g.members.contains(&"HK-Real-01".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
