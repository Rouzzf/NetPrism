use crate::model::{
    AppConfig, AppMatcher, InboundMode, PolicyGroup, PolicyGroupKind, ProxyMode, ProxyNode,
    ProxyProtocol, RuleKind, is_info_dummy_node,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use uuid::Uuid;

pub struct SingBoxCompiler;

impl SingBoxCompiler {
    /// Compiles `AppConfig` into a **sing-box 1.12–1.14 native JSON configuration**
    /// with zero legacy/deprecated fields:
    /// - Typed DNS servers (`https`, `tls`, `udp`, `local`, `fakeip`)
    /// - Custom Hosts via DNS rule `action: "predefined"` + `answer`
    /// - Route actions (`sniff`, `hijack-dns`, `reject`)
    /// - Policy groups (`selector` / `urltest`)
    /// - Multi-process gaming bypass & MITM `auth_user` SOCKS5 egress return
    pub fn compile(config: &AppConfig) -> Value {
        Self::compile_with_ruleset_dir(config, None, None)
    }

    pub fn compile_with_cache_path(
        config: &AppConfig,
        cache_db_path: Option<&Path>,
    ) -> Value {
        Self::compile_with_ruleset_dir(config, cache_db_path, None)
    }

    pub fn compile_with_ruleset_dir(
        config: &AppConfig,
        cache_db_path: Option<&Path>,
        ruleset_dir: Option<&Path>,
    ) -> Value {
        let valid_outbounds = valid_outbound_tags(config);
        let raw_final = match config.mode {
            ProxyMode::Direct => "DIRECT".to_string(),
            ProxyMode::Global | ProxyMode::Rule => config.default_outbound.clone(),
        };
        let final_outbound = if valid_outbounds.contains(&raw_final) {
            raw_final
        } else {
            "DIRECT".to_string()
        };

        let dns = build_dns(config, &final_outbound);
        let inbounds = build_inbounds(config, &valid_outbounds);
        let mut emitted_tags: HashSet<String> = HashSet::new();
        emitted_tags.insert("mitm-in".to_string());
        let endpoints = build_endpoints(config, &valid_outbounds, &mut emitted_tags);
        let outbounds = build_outbounds(config, &valid_outbounds, &mut emitted_tags);
        let (rules, rule_sets) =
            build_route_rules(config, &valid_outbounds, &final_outbound, ruleset_dir);

        let mut route = Map::new();
        route.insert("default_domain_resolver".into(), json!("dns-bootstrap"));
        route.insert("auto_detect_interface".into(), json!(true));
        if !rule_sets.is_empty() {
            route.insert("rule_set".into(), json!(rule_sets));
        }
        route.insert("rules".into(), json!(rules));
        route.insert("final".into(), json!(final_outbound));

        let mut experimental = Map::new();
        experimental.insert(
            "clash_api".into(),
            json!({
                "external_controller": format!("127.0.0.1:{}", config.clash_api_port)
            }),
        );
        if let Some(p) = cache_db_path {
            experimental.insert(
                "cache_file".into(),
                json!({
                    "enabled": true,
                    "path": p.display().to_string(),
                    "store_fakeip": true
                }),
            );
        }

        let mut root = Map::new();
        root.insert(
            "log".into(),
            json!({
                "level": "info",
                "timestamp": true
            }),
        );
        root.insert("dns".into(), dns);
        root.insert("inbounds".into(), json!(inbounds));
        if !endpoints.is_empty() {
            root.insert("endpoints".into(), json!(endpoints));
        }
        root.insert("outbounds".into(), json!(outbounds));
        root.insert("route".into(), Value::Object(route));
        root.insert("experimental".into(), Value::Object(experimental));
        Value::Object(root)
    }

    /// Compiles a minimal, ultra-fast `sing-box` 1.14 config strictly for real end-to-end
    /// latency probing (Unified Delay / URL-Test) — works even when the main proxy is OFF
    /// or when testing nodes from a currently paused subscription.
    pub fn compile_latency_probe_config(
        config: &AppConfig,
        target_nodes: &[ProxyNode],
        socks_port: u16,
        clash_api_port: u16,
    ) -> Value {
        let mut probe_nodes: Vec<ProxyNode> = Vec::new();
        let mut seen_tags: HashSet<String> = HashSet::new();

        for n in target_nodes {
            if matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
                continue;
            }
            if !is_node_structurally_compilable(n) {
                continue;
            }
            if seen_tags.insert(n.tag.clone()) {
                probe_nodes.push(n.clone());
            }
        }

        // Pull in any `detour` target nodes referenced by probe nodes from `config.nodes`.
        let mut idx = 0usize;
        while idx < probe_nodes.len() {
            let detour_opt = probe_nodes[idx]
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "DIRECT" && *s != "BLOCK")
                .map(str::to_string);
            idx += 1;
            if let Some(dt_tag) = detour_opt {
                if !seen_tags.contains(&dt_tag) {
                    if let Some(dep) = config.nodes.iter().find(|c| c.tag == dt_tag) {
                        if !matches!(dep.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                            && is_node_structurally_compilable(dep)
                            && seen_tags.insert(dep.tag.clone())
                        {
                            probe_nodes.push(dep.clone());
                        }
                    }
                }
            }
        }

        let probe_tags: Vec<String> = probe_nodes.iter().map(|n| n.tag.clone()).collect();
        let mut probe_cfg = config.clone();
        probe_cfg.nodes = probe_nodes.clone();
        probe_cfg.policy_groups = Vec::new();

        let mut endpoints: Vec<Value> = Vec::new();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut users: Vec<Value> = Vec::new();
        let mut rules: Vec<Value> = Vec::new();
        let mut emitted: HashSet<String> = HashSet::new();

        for node in &probe_nodes {
            if !emitted.insert(node.tag.clone()) {
                continue;
            }
            let detour_tag = valid_detour_for_node(node, &probe_cfg, &probe_tags);
            if node.protocol == ProxyProtocol::WireGuard {
                if let Some(ep) = compile_wireguard_endpoint(node, detour_tag) {
                    endpoints.push(ep);
                } else {
                    continue;
                }
            } else {
                outbounds.push(compile_node(node, detour_tag));
            }
            users.push(json!({
                "username": node.tag,
                "password": "np"
            }));
            rules.push(json!({
                "inbound": ["mitm-egress-in"],
                "auth_user": [node.tag],
                "outbound": node.tag
            }));
        }

        outbounds.push(json!({ "type": "direct", "tag": "DIRECT" }));
        users.push(json!({ "username": "DIRECT", "password": "np" }));
        rules.push(json!({
            "inbound": ["mitm-egress-in"],
            "auth_user": ["DIRECT"],
            "outbound": "DIRECT"
        }));

        let mut root = Map::new();
        root.insert("log".into(), json!({ "level": "error" }));
        root.insert(
            "dns".into(),
            json!({
                "servers": [{ "tag": "dns-bootstrap", "type": "local" }],
                "final": "dns-bootstrap",
                "strategy": config.dns.strategy.as_singbox_str()
            }),
        );
        root.insert(
            "inbounds".into(),
            json!([{
                "type": "socks",
                "tag": "mitm-egress-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
                "users": users
            }]),
        );
        if !endpoints.is_empty() {
            root.insert("endpoints".into(), json!(endpoints));
        }
        root.insert("outbounds".into(), json!(outbounds));
        root.insert(
            "route".into(),
            json!({
                "default_domain_resolver": "dns-bootstrap",
                "auto_detect_interface": true,
                "rules": rules,
                "final": "DIRECT"
            }),
        );
        root.insert(
            "experimental".into(),
            json!({
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", clash_api_port)
                }
            }),
        );
        Value::Object(root)
    }
}

/// Validates and normalizes a Curve25519 key (Reality `public_key` or WireGuard keys).
/// Rejects malformed/demo keys so a single bad node can NEVER crash `sing-box`.
fn normalize_curve25519_key(raw: &str, url_safe: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    Some(if url_safe {
        URL_SAFE_NO_PAD.encode(decoded)
    } else {
        STANDARD.encode(decoded)
    })
}

/// Sanitizes a Reality `short_id` so it is valid even-length hex <= 16 chars.
/// Prevents Go runtime panic in `reality_client.go` (>16 hex chars) and hex decode FATAL.
fn sanitize_reality_short_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if s.len() % 2 == 1 {
        Some(format!("0{}", s.to_ascii_lowercase()))
    } else {
        Some(s.to_ascii_lowercase())
    }
}

fn is_supported_ss_cipher(cipher: &str) -> bool {
    matches!(
        cipher.to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "rc4-md5"
            | "chacha20-ietf"
            | "xchacha20"
            | "none"
    )
}

fn is_valid_ss2022_password(cipher: &str, password: &str) -> bool {
    let expected_len = match cipher.to_ascii_lowercase().as_str() {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return true,
    };
    let parts: Vec<&str> = password.split(':').collect();
    if parts.is_empty() || parts.iter().any(|p| p.trim().is_empty()) {
        return false;
    }
    parts.iter().all(|part| {
        STANDARD
            .decode(part.trim())
            .or_else(|_| STANDARD_NO_PAD.decode(part.trim()))
            .map(|b| b.len() == expected_len)
            .unwrap_or(false)
    })
}

fn normalize_vmess_security(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => "auto",
        "none" => "none",
        "zero" => "zero",
        "aes-128-gcm" => "aes-128-gcm",
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => "chacha20-poly1305",
        "aes-128-cfb" => "aes-128-cfb",
        "legacy" => "legacy",
        _ => "auto",
    }
}

fn is_valid_local_srs(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 4];
    f.read_exact(&mut header).is_ok() && &header[..3] == b"SRS" && (1..=3).contains(&header[3])
}

fn is_valid_dns_domain(raw: &str) -> bool {
    let d = raw.trim().trim_end_matches('.');
    if d.is_empty() || d.len() > 253 || d.contains(' ') || d.contains('*') || d.contains("://") {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Validates whether a single `ProxyNode` has valid protocol/key structure for `sing-box`
/// regardless of whether its subscription is currently toggled on or off.
pub fn node_structural_incompatibility_reason(node: &ProxyNode) -> Option<&'static str> {
    if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
        return None;
    }
    if is_info_dummy_node(&node.tag) {
        return Some("信息占位节点");
    }
    if node.server.trim().is_empty() || node.port == 0 {
        return Some("服务器或端口无效");
    }
    if let Some(pbk) = node.reality_public_key.as_deref().filter(|s| !s.trim().is_empty()) {
        if normalize_curve25519_key(pbk, true).is_none() {
            return Some("Reality public_key 无效");
        }
    }
    match node.protocol {
        ProxyProtocol::WireGuard => {
            let pk = node
                .wg_peer_public_key
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| (!node.method_or_flow.trim().is_empty()).then_some(node.method_or_flow.as_str()))
                .unwrap_or("");
            if normalize_curve25519_key(&node.password_or_uuid, false).is_none()
                || normalize_curve25519_key(pk, false).is_none()
            {
                return Some("WireGuard 密钥无效");
            }
        }
        ProxyProtocol::Shadowsocks => {
            let cipher = if node.method_or_flow.trim().is_empty() {
                "aes-256-gcm"
            } else {
                node.method_or_flow.trim()
            };
            if node.password_or_uuid.is_empty() {
                return Some("SS 密码为空");
            }
            if !is_supported_ss_cipher(cipher) {
                return Some("不支持的 SS 加密算法");
            }
            if !is_valid_ss2022_password(cipher, &node.password_or_uuid) {
                return Some("SS2022 密钥长度无效");
            }
        }
        ProxyProtocol::Vless | ProxyProtocol::Vmess | ProxyProtocol::Tuic => {
            if Uuid::parse_str(node.password_or_uuid.trim()).is_err() {
                return Some("UUID 格式无效");
            }
        }
        _ => {}
    }
    None
}

pub fn is_node_structurally_compilable(node: &ProxyNode) -> bool {
    node_structural_incompatibility_reason(node).is_none()
}

/// Explains why a `ProxyNode` cannot be compiled into `sing-box` (or `None` if valid).
pub fn node_incompatibility_reason(config: &AppConfig, node: &ProxyNode) -> Option<&'static str> {
    if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
        return None;
    }
    if !config.is_node_source_enabled(node) {
        return Some("订阅已停用");
    }
    node_structural_incompatibility_reason(node)
}

/// Validates whether a single `ProxyNode` can be compiled cleanly into `sing-box`.
pub fn is_node_compilable(config: &AppConfig, node: &ProxyNode) -> bool {
    node_incompatibility_reason(config, node).is_none()
}

/// Outbound tags excluding virtual action target `BLOCK` and uncompilable nodes.
fn valid_outbound_tags(config: &AppConfig) -> Vec<String> {
    let mut tags = Vec::new();
    for g in &config.policy_groups {
        if g.tag != "BLOCK" && !tags.contains(&g.tag) {
            tags.push(g.tag.clone());
        }
    }
    for (region, members) in config.dynamic_region_groups() {
        let has_valid = members.iter().any(|mt| {
            config
                .nodes
                .iter()
                .find(|n| n.tag == *mt)
                .map(|n| is_node_compilable(config, n))
                .unwrap_or(false)
        });
        if has_valid && !tags.iter().any(|t| t == region.auto_tag) {
            tags.push(region.auto_tag.to_string());
        }
    }
    for n in &config.nodes {
        if n.tag != "BLOCK" && is_node_compilable(config, n) && !tags.contains(&n.tag) {
            tags.push(n.tag.clone());
        }
    }
    if !tags.iter().any(|t| t == "DIRECT") {
        tags.push("DIRECT".to_string());
    }
    tags
}

fn build_dns(config: &AppConfig, final_outbound: &str) -> Value {
    let has_real_proxy_node = config.nodes.iter().any(|n| {
        !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
            && is_node_compilable(config, n)
    });
    let use_remote_final =
        config.mode != ProxyMode::Direct && final_outbound != "DIRECT" && has_real_proxy_node;
    let local_detour = "DIRECT";
    let remote_detour = if use_remote_final {
        Some(final_outbound)
    } else {
        None
    };

    let local_is_system = config.dns.local_dns.trim().is_empty()
        || config.dns.local_dns.trim().eq_ignore_ascii_case("local")
        || config.dns.local_dns.trim().eq_ignore_ascii_case("system");
    let local_needs_bootstrap = !local_is_system && is_dns_hostname(&config.dns.local_dns);
    let remote_needs_bootstrap = is_dns_hostname(&config.dns.remote_dns)
        || is_dns_hostname(&config.dns.fallback_dns);
    let mut servers = Vec::new();
    servers.push(json!({
        "tag": "dns-bootstrap",
        "type": "local"
    }));
    let local_resolver = if local_is_system || local_needs_bootstrap || remote_needs_bootstrap {
        "dns-bootstrap"
    } else {
        "dns-local"
    };
    let use_fakeip = config.dns.fake_ip_enabled
        && matches!(config.inbound_mode, InboundMode::Tun | InboundMode::Mixed);
    servers.push(if local_is_system {
        json!({ "tag": "dns-local", "type": "local" })
    } else {
        parse_dns_server(
            "dns-local",
            &config.dns.local_dns,
            Some(local_detour),
            local_resolver,
        )
    });
    servers.push(parse_dns_server(
        "dns-remote",
        &config.dns.remote_dns,
        remote_detour,
        local_resolver,
    ));
    if !config.dns.fallback_dns.trim().is_empty()
        && config.dns.fallback_dns.trim() != config.dns.remote_dns.trim()
    {
        servers.push(parse_dns_server(
            "dns-fallback",
            &config.dns.fallback_dns,
            remote_detour,
            local_resolver,
        ));
    }

    if use_fakeip {
        let range = if is_valid_fakeip_ipv4_cidr(&config.dns.fake_ip_inet4_range) {
            config.dns.fake_ip_inet4_range.trim()
        } else {
            "198.18.0.0/15"
        };
        servers.push(json!({
            "tag": "dns-fakeip",
            "type": "fakeip",
            "inet4_range": range
        }));
    }

    let mut dns_rules = Vec::new();

    // Custom Hosts mapped cleanly via sing-box 1.12+ DNS rule `action: "predefined"`.
    // Emit one rule per Host entry so each domain only receives its own A/AAAA record.
    for h in config.dns.hosts.iter().filter(|h| h.enabled) {
        let d = h.domain.trim();
        if !is_valid_dns_domain(d) {
            continue;
        }
        let Ok(ip) = h.ip.trim().parse::<std::net::IpAddr>() else {
            continue;
        };
        let fqdn = d.trim_end_matches('.');
        let rr_type = if ip.is_ipv4() { "A" } else { "AAAA" };
        dns_rules.push(json!({
            "domain": [fqdn],
            "action": "predefined",
            "answer": [format!("{}. 300 IN {} {}", fqdn, rr_type, ip)]
        }));
    }

    if config.dns.bypass_cn_dns {
        dns_rules.push(json!({
            "domain_suffix": [
                "cn", "baidu.com", "qq.com", "taobao.com", "tmall.com", "jd.com",
                "alipay.com", "bilibili.com", "zhihu.com", "163.com", "douyin.com",
                "xiaohongshu.com", "mi.com", "aliyun.com", "weibo.com", "wechat.com",
                "apple.com", "icloud.com"
            ],
            "server": "dns-local"
        }));
    }

    if use_fakeip {
        let excludes: Vec<String> = config
            .dns
            .fake_ip_exclude
            .iter()
            .filter_map(|s| sanitize_fakeip_exclude_suffix(s))
            .collect();
        if !excludes.is_empty() {
            dns_rules.push(json!({
                "inbound": ["tun-in"],
                "domain_suffix": excludes,
                "server": "dns-local"
            }));
        }
        dns_rules.push(json!({
            "inbound": ["tun-in"],
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));
    }

    json!({
        "servers": servers,
        "rules": dns_rules,
        "final": if use_remote_final { "dns-remote" } else { "dns-local" },
        "strategy": config.dns.strategy.as_singbox_str()
    })
}

fn is_valid_fakeip_ipv4_cidr(raw: &str) -> bool {
    let Some((ip_s, pfx_s)) = raw.trim().split_once('/') else {
        return false;
    };
    ip_s.trim().parse::<std::net::Ipv4Addr>().is_ok()
        && pfx_s.trim().parse::<u8>().map(|p| p <= 30).unwrap_or(false)
}

/// Converts Clash-style `fake-ip-filter` entries (e.g. `+.msftconnecttest.com`, `*.lan`)
/// into safe `sing-box` `domain_suffix` values, dropping unsupported wildcards.
fn sanitize_fakeip_exclude_suffix(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix("+.") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("*.") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('.') {
            s = rest;
        } else {
            break;
        }
    }
    let s = s.trim_end_matches('.');
    if s.is_empty()
        || s.contains('*')
        || s.contains('?')
        || s.contains('/')
        || s.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(s.to_string())
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        let ip = ip_s.trim().parse::<std::net::IpAddr>().ok()?;
        let pfx = pfx_s.trim().parse::<u8>().ok()?;
        let max_pfx = if ip.is_ipv4() { 32 } else { 128 };
        (pfx <= max_pfx).then(|| format!("{}/{}", ip, pfx))
    } else {
        let ip = trimmed.parse::<std::net::IpAddr>().ok()?;
        let pfx = if ip.is_ipv4() { 32 } else { 128 };
        Some(format!("{}/{}", ip, pfx))
    }
}

fn is_dns_hostname(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("local") {
        return false;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("tls://"))
        .or_else(|| trimmed.strip_prefix("udp://"))
        .unwrap_or(trimmed);
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (server, _) = split_host_port(hostport, 53);
    !server.is_empty() && server.parse::<std::net::IpAddr>().is_err()
}

fn parse_dns_server(tag: &str, raw: &str, detour: Option<&str>, bootstrap_resolver: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("local") || trimmed.is_empty() {
        return json!({
            "tag": tag,
            "type": "local"
        });
    }

    if let Some(rest) = trimmed.strip_prefix("https://") {
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{}", p)),
            None => (rest, "/dns-query".to_string()),
        };
        let (server, port) = split_host_port(hostport, 443);
        let server = if server.trim().is_empty() {
            if tag == "dns-local" {
                "223.5.5.5".to_string()
            } else {
                "1.1.1.1".to_string()
            }
        } else {
            server
        };
        let mut obj = Map::new();
        obj.insert("tag".into(), json!(tag));
        obj.insert("type".into(), json!("https"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        obj.insert("path".into(), json!(path));
        if server.parse::<std::net::IpAddr>().is_err() {
            let resolver = if tag == "dns-local" && bootstrap_resolver == "dns-local" {
                "dns-bootstrap"
            } else {
                bootstrap_resolver
            };
            obj.insert("domain_resolver".into(), json!(resolver));
        }
        if let Some(d) = detour {
            if d != "DIRECT" {
                obj.insert("detour".into(), json!(d));
            }
        }
        return Value::Object(obj);
    }

    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (server, port) = split_host_port(rest, 853);
        let server = if server.trim().is_empty() {
            if tag == "dns-local" {
                "223.5.5.5".to_string()
            } else {
                "1.1.1.1".to_string()
            }
        } else {
            server
        };
        let mut obj = Map::new();
        obj.insert("tag".into(), json!(tag));
        obj.insert("type".into(), json!("tls"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        if server.parse::<std::net::IpAddr>().is_err() {
            let resolver = if tag == "dns-local" && bootstrap_resolver == "dns-local" {
                "dns-bootstrap"
            } else {
                bootstrap_resolver
            };
            obj.insert("domain_resolver".into(), json!(resolver));
        }
        if let Some(d) = detour {
            if d != "DIRECT" {
                obj.insert("detour".into(), json!(d));
            }
        }
        return Value::Object(obj);
    }

    let bare = trimmed.strip_prefix("udp://").unwrap_or(trimmed);
    let (server, port) = split_host_port(bare, 53);
    let server = if server.trim().is_empty() {
        if tag == "dns-local" {
            "223.5.5.5".to_string()
        } else {
            "1.1.1.1".to_string()
        }
    } else {
        server
    };
    let mut obj = Map::new();
    obj.insert("tag".into(), json!(tag));
    obj.insert("type".into(), json!("udp"));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    if server.parse::<std::net::IpAddr>().is_err() {
        let resolver = if tag == "dns-local" && bootstrap_resolver == "dns-local" {
            "dns-bootstrap"
        } else {
            bootstrap_resolver
        };
        obj.insert("domain_resolver".into(), json!(resolver));
    }
    Value::Object(obj)
}

fn split_host_port(input: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = input.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (input.trim_matches(['[', ']']).to_string(), default_port)
}

fn build_inbounds(config: &AppConfig, valid_outbounds: &[String]) -> Vec<Value> {
    let mut inbounds = Vec::new();

    if matches!(config.inbound_mode, InboundMode::Tun | InboundMode::Mixed) {
        let mut tun = Map::new();
        tun.insert("type".into(), json!("tun"));
        tun.insert("tag".into(), json!("tun-in"));
        if cfg!(target_os = "windows") {
            tun.insert("interface_name".into(), json!("NetPrism"));
        } else if !cfg!(target_os = "macos") {
            tun.insert("interface_name".into(), json!("tun0"));
        }
        tun.insert("address".into(), json!(["172.19.0.1/30"]));
        tun.insert("mtu".into(), json!(config.tun.mtu.clamp(1280, 9000)));
        tun.insert("auto_route".into(), json!(true));
        tun.insert("strict_route".into(), json!(config.tun.strict_route));
        tun.insert(
            "stack".into(),
            json!(match config.tun.stack.as_str() {
                "system" => "system",
                "gvisor" => "gvisor",
                _ => "mixed",
            }),
        );
        let excludes: Vec<String> = config
            .tun
            .route_exclude_address
            .iter()
            .filter_map(|s| normalize_cidr(s))
            .collect();
        if !excludes.is_empty() {
            tun.insert("route_exclude_address".into(), json!(excludes));
        }
        inbounds.push(Value::Object(tun));
    }

    // Always expose local `mixed-in` so terminal vars, self-checks, and Exit Lab probes
    // work seamlessly even when InboundMode is pure TUN.
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if config.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": config.mixed_port
    }));

    let users: Vec<Value> = valid_outbounds
        .iter()
        .map(|tag| {
            json!({
                "username": tag,
                "password": "np"
            })
        })
        .collect();

    inbounds.push(json!({
        "type": "socks",
        "tag": "mitm-egress-in",
        "listen": "127.0.0.1",
        "listen_port": config.mitm.egress_socks_port,
        "users": users
    }));

    inbounds
}

fn compile_wireguard_endpoint(node: &ProxyNode, detour_tag: Option<&str>) -> Option<Value> {
    let mut local_addrs: Vec<String> = Vec::new();
    for raw in node
        .wg_local_address
        .as_deref()
        .unwrap_or("172.16.0.2/32")
        .split(',')
    {
        if let Some(cidr) = normalize_cidr(raw) {
            if !local_addrs.contains(&cidr) {
                local_addrs.push(cidr);
            }
        }
    }
    if local_addrs.is_empty() {
        local_addrs.push("172.16.0.2/32".to_string());
    }
    let peer_pk_raw = node
        .wg_peer_public_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!node.method_or_flow.trim().is_empty()).then_some(node.method_or_flow.as_str()))
        .unwrap_or("");
    let (Some(priv_key), Some(peer_pk)) = (
        normalize_curve25519_key(&node.password_or_uuid, false),
        normalize_curve25519_key(peer_pk_raw, false),
    ) else {
        return None;
    };
    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    ep.insert("tag".into(), json!(node.tag));
    ep.insert("address".into(), json!(local_addrs));
    ep.insert("private_key".into(), json!(priv_key));
    ep.insert(
        "peers".into(),
        json!([{
            "address": node.server,
            "port": node.port,
            "public_key": peer_pk,
            "allowed_ips": ["0.0.0.0/0", "::/0"]
        }]),
    );
    ep.insert("mtu".into(), json!(node.wg_mtu.unwrap_or(1280).clamp(1280, 1500)));
    if let Some(dt) = detour_tag {
        ep.insert("detour".into(), json!(dt));
    }
    Some(Value::Object(ep))
}

fn build_endpoints(
    config: &AppConfig,
    valid_outbounds: &[String],
    emitted_tags: &mut HashSet<String>,
) -> Vec<Value> {
    let mut endpoints = Vec::new();
    for node in &config.nodes {
        if node.protocol != ProxyProtocol::WireGuard || !is_node_compilable(config, node) {
            continue;
        }
        if !emitted_tags.insert(node.tag.clone()) {
            continue;
        }
        let dt = valid_detour_for_node(node, config, valid_outbounds);
        if let Some(ep) = compile_wireguard_endpoint(node, dt) {
            endpoints.push(ep);
        }
    }
    endpoints
}

fn build_outbounds(
    config: &AppConfig,
    valid_outbounds: &[String],
    emitted_tags: &mut HashSet<String>,
) -> Vec<Value> {
    let mut outbounds = vec![json!({
        "type": "http",
        "tag": "mitm-in",
        "server": "127.0.0.1",
        "server_port": config.mitm.listen_port
    })];

    let safe_members = break_policy_group_cycles(&config.policy_groups, &config.nodes, valid_outbounds);
    for group in &config.policy_groups {
        if !emitted_tags.insert(group.tag.clone()) {
            continue;
        }
        let members = safe_members
            .get(&group.tag)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        outbounds.push(compile_policy_group(group, members));
    }

    // Dynamic per-region fastest `url-test` groups (e.g. `🇸🇬 新加坡 · 自动最快`).
    for (region, raw_members) in config.dynamic_region_groups() {
        if emitted_tags.contains(region.auto_tag) {
            continue;
        }
        let region_members: Vec<String> = raw_members
            .into_iter()
            .filter(|m| valid_outbounds.contains(m))
            .collect();
        if region_members.is_empty() {
            continue;
        }
        emitted_tags.insert(region.auto_tag.to_string());
        let test_url = if config.url_test_url.trim().is_empty() {
            "http://www.gstatic.com/generate_204"
        } else {
            config.url_test_url.trim()
        };
        outbounds.push(json!({
            "type": "urltest",
            "tag": region.auto_tag,
            "outbounds": region_members,
            "url": test_url,
            "interval": "3m",
            "idle_timeout": "30m",
            "tolerance": 50
        }));
    }

    for node in &config.nodes {
        if matches!(node.protocol, ProxyProtocol::Block | ProxyProtocol::WireGuard)
            || !is_node_compilable(config, node)
            || !emitted_tags.insert(node.tag.clone())
        {
            continue;
        }
        let detour_tag = valid_detour_for_node(node, config, valid_outbounds);
        outbounds.push(compile_node(node, detour_tag));
    }

    if emitted_tags.insert("DIRECT".to_string()) {
        outbounds.push(json!({ "type": "direct", "tag": "DIRECT" }));
    }

    outbounds
}

/// Validates a node's `detour` (proxy chain / `dialer-proxy`) so it references
/// a real outbound and never creates a self-loop, multi-node cycle, or cycle
/// through a policy group / dynamic region group.
fn valid_detour_for_node<'a>(
    node: &'a ProxyNode,
    config: &AppConfig,
    valid_outbounds: &[String],
) -> Option<&'a str> {
    if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
        return None;
    }
    let target = node.detour.as_deref()?.trim();
    if target.is_empty() || target == node.tag || target == "DIRECT" || target == "BLOCK" {
        return None;
    }
    if !valid_outbounds.iter().any(|t| t == target) {
        return None;
    }
    // BFS over combined graph (node.detour + policy_groups + dynamic_region_groups)
    // to check if `target` can transitively reach `node.tag`.
    let region_groups = config.dynamic_region_groups();
    let mut visited: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = vec![target.to_string()];
    while let Some(cur) = stack.pop() {
        if cur == node.tag {
            return None;
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(next_node) = config.nodes.iter().find(|n| n.tag == cur) {
            if let Some(next_d) = next_node
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                stack.push(next_d.to_string());
            }
        }
        if let Some(grp) = config.policy_groups.iter().find(|g| g.tag == cur) {
            for m in grp.resolve_members(&config.nodes) {
                stack.push(m);
            }
        }
        if let Some((_, members)) = region_groups.iter().find(|(r, _)| r.auto_tag == cur) {
            for m in members {
                stack.push(m.clone());
            }
        }
    }
    Some(target)
}

/// Strips any inter-group edges that would form a dependency cycle so `sing-box`
/// never rejects or deadlocks on cyclic subscription `proxy-groups`.
fn break_policy_group_cycles(
    groups: &[PolicyGroup],
    all_nodes: &[ProxyNode],
    valid_outbounds: &[String],
) -> HashMap<String, Vec<String>> {
    let group_tags: HashSet<&str> = groups.iter().map(|g| g.tag.as_str()).collect();
    let valid_set: HashSet<&str> = valid_outbounds.iter().map(String::as_str).collect();
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    for g in groups {
        let mut seen = HashSet::new();
        let resolved = g.resolve_members(all_nodes);
        let members: Vec<String> = resolved
            .into_iter()
            .filter(|m| {
                m != "BLOCK"
                    && *m != g.tag
                    && valid_set.contains(m.as_str())
                    && seen.insert(m.clone())
            })
            .collect();
        adj.insert(g.tag.clone(), members);
    }

    fn dfs(
        u: &str,
        adj: &mut HashMap<String, Vec<String>>,
        group_tags: &HashSet<&str>,
        color: &mut HashMap<String, u8>,
    ) {
        color.insert(u.to_string(), 1); // gray (visiting)
        let children = adj.get(u).cloned().unwrap_or_default();
        let mut kept = Vec::with_capacity(children.len());
        for v in children {
            if group_tags.contains(v.as_str()) {
                match color.get(&v).copied().unwrap_or(0) {
                    1 => continue, // back-edge creates a cycle -> drop
                    0 => {
                        dfs(&v, adj, group_tags, color);
                    }
                    _ => {}
                }
            }
            kept.push(v);
        }
        adj.insert(u.to_string(), kept);
        color.insert(u.to_string(), 2); // black (done)
    }

    let mut color: HashMap<String, u8> = HashMap::new();
    for g in groups {
        if color.get(&g.tag).copied().unwrap_or(0) == 0 {
            dfs(&g.tag, &mut adj, &group_tags, &mut color);
        }
    }
    adj
}

fn compile_policy_group(group: &PolicyGroup, safe_members: &[String]) -> Value {
    let members = if safe_members.is_empty() {
        vec!["DIRECT".to_string()]
    } else {
        safe_members.to_vec()
    };
    let default_sel = if members.contains(&group.selected) {
        group.selected.clone()
    } else {
        members[0].clone()
    };

    let interval_secs = group.interval_secs.clamp(30, 1800);
    let interval_str = format!("{}s", interval_secs);
    let idle_timeout_str = format!("{}s", (interval_secs * 2).max(1800));
    let test_url = if group.test_url.trim().is_empty() {
        "http://www.gstatic.com/generate_204"
    } else {
        group.test_url.trim()
    };
    match group.kind {
        PolicyGroupKind::Select => json!({
            "type": "selector",
            "tag": group.tag,
            "outbounds": members,
            "default": default_sel
        }),
        PolicyGroupKind::UrlTest => json!({
            "type": "urltest",
            "tag": group.tag,
            "outbounds": members,
            "url": test_url,
            "interval": interval_str,
            "idle_timeout": idle_timeout_str,
            "tolerance": group.tolerance_ms
        }),
        PolicyGroupKind::Fallback => json!({
            "type": "urltest",
            "tag": group.tag,
            "outbounds": members,
            "url": test_url,
            "interval": interval_str,
            "idle_timeout": idle_timeout_str,
            "tolerance": group.tolerance_ms.max(5000)
        }),
    }
}

fn compile_node(node: &ProxyNode, detour_tag: Option<&str>) -> Value {
    let mut val = match node.protocol {
        ProxyProtocol::Direct => json!({ "type": "direct", "tag": node.tag }),
        ProxyProtocol::Block => json!({ "type": "direct", "tag": node.tag }),
        ProxyProtocol::Shadowsocks => {
            let method = if node.method_or_flow.trim().is_empty() {
                "aes-256-gcm"
            } else {
                node.method_or_flow.trim()
            };
            let mut obj = Map::new();
            obj.insert("type".into(), json!("shadowsocks"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("method".into(), json!(method));
            obj.insert("password".into(), json!(node.password_or_uuid));
            if let Some(plugin) = node.plugin.as_deref().map(str::trim) {
                let norm = match plugin.to_ascii_lowercase().as_str() {
                    "obfs" | "simple-obfs" | "obfs-local" => Some("obfs-local"),
                    "v2ray-plugin" => Some("v2ray-plugin"),
                    _ => None,
                };
                if let Some(p) = norm {
                    obj.insert("plugin".into(), json!(p));
                    if let Some(po) = node.plugin_opts.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        obj.insert("plugin_opts".into(), json!(po));
                    }
                }
            }
            if node.udp_over_tcp {
                obj.insert("udp_over_tcp".into(), json!(true));
            }
            if !node.udp {
                obj.insert("network".into(), json!("tcp"));
            }
            Value::Object(obj)
        }
        ProxyProtocol::Trojan => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("trojan"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.password_or_uuid));
            if !node.udp {
                obj.insert("network".into(), json!("tcp"));
            }
            if node.tls {
                obj.insert("tls".into(), build_tls_object(node, true));
            }
            if let Some(tr) = build_transport_object(node) {
                obj.insert("transport".into(), tr);
            }
            Value::Object(obj)
        }
        ProxyProtocol::Vless => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("vless"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("uuid".into(), json!(node.password_or_uuid.trim()));
            if node.method_or_flow.trim() == "xtls-rprx-vision" {
                obj.insert("flow".into(), json!("xtls-rprx-vision"));
            }
            if !node.udp {
                obj.insert("network".into(), json!("tcp"));
            }
            if node.tls {
                obj.insert("tls".into(), build_tls_object(node, true));
            }
            if let Some(tr) = build_transport_object(node) {
                obj.insert("transport".into(), tr);
            }
            Value::Object(obj)
        }
        ProxyProtocol::Vmess => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("vmess"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("uuid".into(), json!(node.password_or_uuid));
            let security = normalize_vmess_security(&node.method_or_flow);
            obj.insert("security".into(), json!(security));
            obj.insert("alter_id".into(), json!(node.alter_id));
            if !node.udp {
                obj.insert("network".into(), json!("tcp"));
            }
            if node.tls {
                obj.insert("tls".into(), build_tls_object(node, true));
            }
            if let Some(tr) = build_transport_object(node) {
                obj.insert("transport".into(), tr);
            }
            Value::Object(obj)
        }
        ProxyProtocol::Hysteria2 => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("hysteria2"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.password_or_uuid));
            if let Some(up) = node.hy2_up_mbps.filter(|&v| v > 0) {
                obj.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = node.hy2_down_mbps.filter(|&v| v > 0) {
                obj.insert("down_mbps".into(), json!(down));
            }
            if let Some(obfs_type) = node.obfs.as_deref().map(str::trim) {
                if obfs_type.eq_ignore_ascii_case("salamander") {
                    if let Some(pw) = node.obfs_password.as_deref().filter(|s| !s.is_empty()) {
                        let mut obfs = Map::new();
                        obfs.insert("type".into(), json!("salamander"));
                        obfs.insert("password".into(), json!(pw));
                        obj.insert("obfs".into(), Value::Object(obfs));
                    }
                }
            }
            obj.insert("tls".into(), build_tls_object(node, false));
            Value::Object(obj)
        }
        ProxyProtocol::Tuic => {
            let cc = match node
                .tuic_congestion
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("cubic") => "cubic",
                Some("new_reno") | Some("newreno") => "new_reno",
                _ => "bbr",
            };
            json!({
                "type": "tuic",
                "tag": node.tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": node.password_or_uuid,
                "password": node.method_or_flow,
                "congestion_control": cc,
                "tls": build_tls_object(node, false)
            })
        }
        ProxyProtocol::Socks5 => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("socks"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("version".into(), json!("5"));
            if !node.method_or_flow.trim().is_empty() {
                obj.insert("username".into(), json!(node.method_or_flow.trim()));
            }
            if !node.password_or_uuid.is_empty() {
                obj.insert("password".into(), json!(node.password_or_uuid));
            }
            if !node.udp {
                obj.insert("network".into(), json!("tcp"));
            }
            Value::Object(obj)
        }
        ProxyProtocol::Http => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            if !node.method_or_flow.trim().is_empty() {
                obj.insert("username".into(), json!(node.method_or_flow.trim()));
            }
            if !node.password_or_uuid.is_empty() {
                obj.insert("password".into(), json!(node.password_or_uuid));
            }
            if node.tls {
                obj.insert("tls".into(), build_tls_object(node, true));
            }
            Value::Object(obj)
        }
        ProxyProtocol::WireGuard => json!({ "type": "direct", "tag": node.tag }),
        ProxyProtocol::Ssh => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("ssh"));
            obj.insert("tag".into(), json!(node.tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            let user = if node.method_or_flow.trim().is_empty() {
                "root"
            } else {
                node.method_or_flow.trim()
            };
            obj.insert("user".into(), json!(user));
            if !node.password_or_uuid.is_empty() {
                obj.insert("password".into(), json!(node.password_or_uuid));
            }
            if let Some(pk) = node.ssh_private_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if pk.contains("BEGIN ") {
                    obj.insert("private_key".into(), json!(pk));
                } else if Path::new(pk).is_file() {
                    obj.insert("private_key_path".into(), json!(pk));
                }
            }
            Value::Object(obj)
        }
    };
    if let (Some(dt), Some(map)) = (detour_tag, val.as_object_mut()) {
        map.insert("detour".into(), json!(dt));
    }
    val
}

fn build_transport_object(node: &ProxyNode) -> Option<Value> {
    let net = node.network.as_deref()?.trim().to_ascii_lowercase();
    match net.as_str() {
        "ws" | "websocket" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            if let Some(path) = node.ws_path.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("path".into(), json!(path));
            }
            if let Some(host) = node.ws_host.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("headers".into(), json!({ "Host": host }));
            }
            if let Some(ed) = node.ws_max_early_data.filter(|&v| v > 0) {
                tr.insert("max_early_data".into(), json!(ed));
                let hdr = node
                    .ws_early_data_header
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Sec-WebSocket-Protocol");
                tr.insert("early_data_header_name".into(), json!(hdr));
            }
            Some(Value::Object(tr))
        }
        "grpc" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("grpc"));
            if let Some(svc) = node.grpc_service_name.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("service_name".into(), json!(svc));
            }
            Some(Value::Object(tr))
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            if let Some(path) = node.ws_path.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("path".into(), json!(path));
            }
            if let Some(host) = node.ws_host.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("host".into(), json!(host));
            }
            Some(Value::Object(tr))
        }
        "http" | "h2" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("http"));
            if let Some(path) = node.ws_path.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("path".into(), json!(path));
            }
            if let Some(host) = node.ws_host.as_deref().filter(|s| !s.is_empty()) {
                tr.insert("host".into(), json!([host]));
            }
            Some(Value::Object(tr))
        }
        _ => None,
    }
}

fn normalize_utls_fingerprint(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome" => Some("chrome"),
        "firefox" => Some("firefox"),
        "safari" => Some("safari"),
        "ios" => Some("ios"),
        "android" => Some("android"),
        "edge" => Some("edge"),
        "360" => Some("360"),
        "qq" => Some("qq"),
        "random" => Some("random"),
        "randomized" => Some("randomized"),
        _ => None,
    }
}

fn build_tls_object(node: &ProxyNode, allow_utls: bool) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    let sni_opt = node
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            node.ws_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_err())
        });
    if let Some(sni) = sni_opt {
        tls.insert("server_name".into(), json!(sni));
    }
    if node.skip_cert_verify {
        tls.insert("insecure".into(), json!(true));
    }
    if !node.alpn.is_empty() {
        tls.insert("alpn".into(), json!(node.alpn));
    }
    let mut has_reality = false;
    if let Some(pbk_raw) = node.reality_public_key.as_deref() {
        if let Some(pbk) = normalize_curve25519_key(pbk_raw, true) {
            has_reality = true;
            let mut reality = Map::new();
            reality.insert("enabled".into(), json!(true));
            reality.insert("public_key".into(), json!(pbk));
            if let Some(sid) = node.reality_short_id.as_deref().and_then(sanitize_reality_short_id) {
                reality.insert("short_id".into(), json!(sid));
            }
            tls.insert("reality".into(), Value::Object(reality));
        }
    }
    if allow_utls {
        let fp = node
            .client_fingerprint
            .as_deref()
            .and_then(normalize_utls_fingerprint);
        if let Some(fp_val) = fp.or_else(|| has_reality.then_some("chrome")) {
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp_val
                }),
            );
        }
    }
    Value::Object(tls)
}

fn build_route_rules(
    config: &AppConfig,
    valid_outbounds: &[String],
    final_outbound: &str,
    ruleset_dir: Option<&Path>,
) -> (Vec<Value>, Vec<Value>) {
    let mut rules = vec![
        // 1. Hijack DNS traffic action first (replaces deprecated `dns-out` outbound).
        json!({
            "protocol": "dns",
            "action": "hijack-dns"
        }),
    ];

    // 1b. Resolve custom Hosts domains via `dns.rules` (`action: "predefined"`) so
    //     HTTP/SOCKS/mixed inbound clients honor user Hosts instead of bypassing dns.rules.
    let active_host_domains: Vec<String> = config
        .dns
        .hosts
        .iter()
        .filter(|h| {
            h.enabled
                && !h.domain.trim().is_empty()
                && h.ip.trim().parse::<std::net::IpAddr>().is_ok()
        })
        .map(|h| h.domain.trim().to_string())
        .collect();
    if !active_host_domains.is_empty() {
        rules.push(json!({
            "domain": active_host_domains,
            "action": "resolve"
        }));
    }

    // 2. Private IP direct bypass before sniffing so LAN SSH / databases / AirDrop never stall.
    if config.tun.direct_private_ip {
        rules.push(json!({
            "ip_is_private": true,
            "outbound": "DIRECT"
        }));
    }

    // 3. Anti-deadlock protocol sniffing: skip blocking sniff on server-speaks-first
    //    protocols (SSH/Termius/MySQL/PostgreSQL/Redis/SMTP/RDP/VNC) so they never hang.
    if config.tun.bypass_sniff_server_first
        && (!config.tun.bypass_sniff_ports.is_empty()
            || !config.tun.bypass_sniff_processes.is_empty())
    {
        let mut sub_rules = Vec::new();
        if !config.tun.bypass_sniff_ports.is_empty() {
            sub_rules.push(json!({
                "port": config.tun.bypass_sniff_ports,
                "invert": true
            }));
        }
        let procs: Vec<&str> = config
            .tun
            .bypass_sniff_processes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !procs.is_empty() {
            sub_rules.push(json!({
                "process_name": procs,
                "invert": true
            }));
        }
        rules.push(json!({
            "type": "logical",
            "mode": "and",
            "rules": sub_rules,
            "action": "sniff",
            "timeout": "300ms"
        }));
    } else {
        rules.push(json!({
            "action": "sniff",
            "timeout": "300ms"
        }));
    }
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut seen_rule_sets: Vec<String> = Vec::new();

    // 3. MITM egress return rules: route traffic coming back from `netprism-mitm`
    //    directly to the outbound specified by SOCKS5 `auth_user`.
    for tag in valid_outbounds {
        rules.push(json!({
            "inbound": ["mitm-egress-in"],
            "auth_user": [tag],
            "outbound": tag
        }));
    }

    let active_user_inbounds: Vec<&str> = match config.inbound_mode {
        InboundMode::Tun => vec!["tun-in", "mixed-in"],
        InboundMode::SystemProxy => vec!["mixed-in"],
        InboundMode::Mixed => vec!["tun-in", "mixed-in"],
    };

    if matches!(config.mode, ProxyMode::Rule | ProxyMode::Global) {
        // 4. Per-app and multi-process rules (highest priority after DNS/egress).
        if config.mode == ProxyMode::Rule {
            for app_rule in config.app_rules.iter().filter(|r| r.enabled) {
                let mut all_matchers = vec![&app_rule.matcher];
                all_matchers.extend(app_rule.extra_matchers.iter());

                for matcher in all_matchers {
                    let (match_key, match_val) = matcher_to_singbox_field(matcher);

                    if app_rule.target_outbound == "BLOCK" {
                        let mut reject_rule = Map::new();
                        reject_rule.insert(match_key.into(), match_val);
                        reject_rule.insert("action".into(), json!("reject"));
                        rules.push(Value::Object(reject_rule));
                        continue;
                    }

                    if config.mitm.enabled && app_rule.mitm_enabled {
                        if config.mitm.quic_downgrade {
                            let mut quic_rule = Map::new();
                            quic_rule.insert(match_key.into(), match_val.clone());
                            quic_rule.insert("network".into(), json!("udp"));
                            quic_rule.insert("port".into(), json!([443]));
                            quic_rule.insert("action".into(), json!("reject"));
                            rules.push(Value::Object(quic_rule));
                        }

                        let mut tcp_mitm_rule = Map::new();
                        tcp_mitm_rule.insert(match_key.into(), match_val.clone());
                        tcp_mitm_rule.insert("network".into(), json!("tcp"));
                        tcp_mitm_rule.insert("outbound".into(), json!("mitm-in"));
                        rules.push(Value::Object(tcp_mitm_rule));
                    }

                    let resolved_target = if valid_outbounds.contains(&app_rule.target_outbound) {
                        app_rule.target_outbound.as_str()
                    } else {
                        final_outbound
                    };
                    let mut direct_outbound_rule = Map::new();
                    direct_outbound_rule.insert(match_key.into(), match_val);
                    direct_outbound_rule.insert("outbound".into(), json!(resolved_target));
                    rules.push(Value::Object(direct_outbound_rule));
                }
            }
        }

        // 4b. Global HTTP/HTTPS MITM capture (after per-app rules so games with mitm=false bypass).
        if config.mitm.enabled && config.mitm.capture_all_http && !active_user_inbounds.is_empty() {
            let excluded_procs = [
                "netprism-app",
                "netprism-app.exe",
                "sing-box",
                "sing-box.exe",
            ];
            if config.mitm.quic_downgrade {
                rules.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        { "inbound": active_user_inbounds },
                        { "process_name": excluded_procs, "invert": true },
                        { "network": "udp" },
                        { "port": [443] }
                    ],
                    "action": "reject"
                }));
            }
            rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    { "inbound": active_user_inbounds },
                    { "process_name": excluded_procs, "invert": true },
                    { "network": "tcp" },
                    { "port": [80, 443, 8080, 8443] }
                ],
                "outbound": "mitm-in"
            }));
        }

        if config.mode == ProxyMode::Rule {
            // 5. Rules contributed by enabled Surge Modules.
            for module in config.modules.iter().filter(|m| m.enabled) {
                for rr in module.rules.iter().filter(|r| r.enabled) {
                    if let Some(val) = compile_route_rule(
                        rr.kind,
                        &rr.pattern,
                        &rr.target_outbound,
                        valid_outbounds,
                        final_outbound,
                        &mut rule_sets,
                        &mut seen_rule_sets,
                        ruleset_dir,
                    ) {
                        rules.push(val);
                    }
                }
            }

            // 6. Domain / IP / Geo rules in user-defined priority order.
            for rr in config.route_rules.iter().filter(|r| r.enabled) {
                if let Some(val) = compile_route_rule(
                    rr.kind,
                    &rr.pattern,
                    &rr.target_outbound,
                    valid_outbounds,
                    final_outbound,
                    &mut rule_sets,
                    &mut seen_rule_sets,
                    ruleset_dir,
                ) {
                    rules.push(val);
                }
            }
        }
    }

    (rules, rule_sets)
}

fn push_local_rule_set(
    tag: &str,
    path: &Path,
    rule_sets: &mut Vec<Value>,
    seen: &mut Vec<String>,
) {
    if seen.iter().any(|s| s == tag) {
        return;
    }
    seen.push(tag.to_string());
    let mut rs = Map::new();
    rs.insert("tag".into(), json!(tag));
    rs.insert("type".into(), json!("local"));
    rs.insert("format".into(), json!("binary"));
    rs.insert("path".into(), json!(path.display().to_string()));
    rule_sets.push(Value::Object(rs));
}

fn builtin_geosite_fallback_domains(norm: &str) -> Option<&'static [&'static str]> {
    Some(match norm {
        "tiktok" => &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com", "ibytedtos.com", "musical.ly"],
        "youtube" => &["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com"],
        "google" => &["google.com", "googleapis.com", "gstatic.com", "gmail.com", "googleusercontent.com", "g.co"],
        "google-gemini" => &["gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"],
        "openai" => &["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
        "anthropic" => &["anthropic.com", "claude.ai", "claude.com"],
        "netflix" => &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"],
        "disney" => &["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
        "spotify" => &["spotify.com", "scdn.co", "spoti.fi"],
        "telegram" => &["telegram.org", "t.me", "telegra.ph", "tdesktop.com"],
        "twitter" => &["x.com", "twitter.com", "twimg.com", "t.co"],
        "github" => &["github.com", "githubusercontent.com", "githubassets.com", "ghcr.io", "github.io"],
        "apple" => &["apple.com", "icloud.com", "mzstatic.com", "aaplimg.com"],
        "microsoft" => &["microsoft.com", "windows.com", "office.com", "live.com", "outlook.com", "microsoftonline.com"],
        "steam" => &["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamgames.com"],
        "category-ads-all" => &["doubleclick.net", "googlesyndication.com", "googleadservices.com", "adsrvr.org", "adservice.google.com"],
        "cn" => &["cn", "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "tmall.com", "jd.com", "alipay.com", "bilibili.com", "zhihu.com", "163.com", "douyin.com", "bytedance.com", "xiaohongshu.com", "mi.com", "aliyun.com", "weibo.com"],
        _ => return None,
    })
}

fn compile_route_rule(
    kind: RuleKind,
    raw_pattern: &str,
    target: &str,
    valid_outbounds: &[String],
    final_outbound: &str,
    rule_sets: &mut Vec<Value>,
    seen_rule_sets: &mut Vec<String>,
    ruleset_dir: Option<&Path>,
) -> Option<Value> {
    let pattern = raw_pattern.trim();
    if pattern.is_empty() {
        return None;
    }

    let mut obj = Map::new();
    let split_list = |s: &str| -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect()
    };
    match kind {
        RuleKind::Domain => {
            let items = split_list(pattern);
            if items.is_empty() {
                return None;
            }
            obj.insert("domain".into(), json!(items));
        }
        RuleKind::DomainSuffix => {
            let items = split_list(pattern);
            if items.is_empty() {
                return None;
            }
            obj.insert("domain_suffix".into(), json!(items));
        }
        RuleKind::DomainKeyword => {
            let items = split_list(pattern);
            if items.is_empty() {
                return None;
            }
            obj.insert("domain_keyword".into(), json!(items));
        }
        RuleKind::IpCidr => {
            let items: Vec<String> = pattern
                .split(',')
                .filter_map(normalize_cidr)
                .collect();
            if items.is_empty() {
                return None;
            }
            obj.insert("ip_cidr".into(), json!(items));
        }
        RuleKind::Port => {
            let ports: Vec<u16> = pattern
                .split(',')
                .filter_map(|s| s.trim().parse::<u16>().ok())
                .collect();
            if ports.is_empty() {
                return None;
            }
            obj.insert("port".into(), json!(ports));
        }
        RuleKind::ProcessName => {
            let procs: Vec<String> = pattern
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if procs.is_empty() {
                return None;
            }
            obj.insert("process_name".into(), json!(procs));
        }
        RuleKind::RuleSet => {
            if pattern.starts_with("http://") || pattern.starts_with("https://") {
                let mut hash: u64 = 0xcbf29ce484222325;
                for b in pattern.as_bytes() {
                    hash ^= *b as u64;
                    hash = hash.wrapping_mul(0x100000001b3);
                }
                let tag = format!("rs-custom-{:08x}", hash & 0xffff_ffff);
                let format = if pattern.to_ascii_lowercase().ends_with(".json") {
                    "source"
                } else {
                    "binary"
                };
                if !seen_rule_sets.iter().any(|s| s == &tag) {
                    seen_rule_sets.push(tag.clone());
                    let mut rs = Map::new();
                    rs.insert("tag".into(), json!(tag));
                    rs.insert("type".into(), json!("remote"));
                    rs.insert("format".into(), json!(format));
                    rs.insert("url".into(), json!(pattern));
                    rs.insert("update_interval".into(), json!("1d"));
                    rule_sets.push(Value::Object(rs));
                }
                obj.insert("rule_set".into(), json!([tag]));
            } else if seen_rule_sets.iter().any(|s| s == pattern) {
                obj.insert("rule_set".into(), json!([pattern]));
            } else {
                // Unknown bare rule-set tag without a defined remote/local entry would crash sing-box.
                return None;
            }
        }
        RuleKind::GeoSite => {
            let norm = pattern.to_ascii_lowercase();
            let tag = format!("geosite-{}", norm);
            let local_file = ruleset_dir.map(|d| d.join(format!("{}.srs", tag)));
            if let Some(p) = local_file.as_ref().filter(|p| is_valid_local_srs(p)) {
                push_local_rule_set(&tag, p, rule_sets, seen_rule_sets);
                obj.insert("rule_set".into(), json!([tag]));
            } else if let Some(domains) = builtin_geosite_fallback_domains(&norm) {
                obj.insert("domain_suffix".into(), json!(domains));
            } else {
                // Unknown GeoSite tag without cached local .srs -> skip safely to avoid offline boot hang.
                return None;
            }
        }
        RuleKind::GeoIp => {
            let norm = pattern.to_ascii_lowercase();
            match norm.as_str() {
                "private" | "lan" => {
                    obj.insert("ip_is_private".into(), json!(true));
                }
                _ => {
                    let tag = format!("geoip-{}", norm);
                    let local_file = ruleset_dir.map(|d| d.join(format!("{}.srs", tag)));
                    if let Some(p) = local_file.as_ref().filter(|p| is_valid_local_srs(p)) {
                        push_local_rule_set(&tag, p, rule_sets, seen_rule_sets);
                        obj.insert("rule_set".into(), json!([tag]));
                    } else {
                        // Offline fallback when GeoIP .srs has not been synced from GitHub yet.
                        return None;
                    }
                }
            }
        }
    }

    if target == "BLOCK" {
        obj.insert("action".into(), json!("reject"));
    } else {
        let resolved = if valid_outbounds.iter().any(|t| t == target) {
            target
        } else {
            final_outbound
        };
        obj.insert("outbound".into(), json!(resolved));
    }

    Some(Value::Object(obj))
}

fn matcher_to_singbox_field(matcher: &AppMatcher) -> (&'static str, Value) {
    match matcher {
        AppMatcher::ProcessName(name) => ("process_name", json!([name])),
        AppMatcher::ProcessPath(path) => ("process_path", json!([path])),
        AppMatcher::DirectoryPrefix(dir) => ("process_path_regex", json!([directory_to_regex(dir)])),
    }
}

fn directory_to_regex(dir: &str) -> String {
    let trimmed = dir.trim_end_matches(['/', '\\']);
    let escaped = escape_regex(trimmed);
    if trimmed.contains('\\') {
        format!("^{}[\\\\/].*", escaped)
    } else {
        format!("^{}/.*", escaped)
    }
}

fn escape_regex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppRule;

    #[test]
    fn multi_game_rules_bypass_mitm() {
        let mut config = AppConfig::sample_default();
        config.mitm.enabled = true;
        config.app_rules = vec![
            AppRule {
                id: "g1".into(),
                display_name: "Game A".into(),
                matcher: AppMatcher::DirectoryPrefix("/Applications/GameA.app".into()),
                extra_matchers: vec![AppMatcher::ProcessName("GameALauncher".into())],
                target_outbound: "JP-Game-HY2".into(),
                mitm_enabled: false,
                enabled: true,
            },
            AppRule {
                id: "g2".into(),
                display_name: "Game B".into(),
                matcher: AppMatcher::DirectoryPrefix(r"C:\Games\GameB".into()),
                extra_matchers: Vec::new(),
                target_outbound: "SG-LowLatency-VLESS".into(),
                mitm_enabled: false,
                enabled: true,
            },
        ];

        let compiled = SingBoxCompiler::compile(&config);
        let rules = compiled["route"]["rules"].as_array().unwrap();

        let game_a_rule = rules
            .iter()
            .find(|r| r["process_path_regex"][0].as_str() == Some("^/Applications/GameA\\.app/.*"))
            .unwrap();
        assert_eq!(game_a_rule["outbound"], "JP-Game-HY2");

        let game_b_rule = rules
            .iter()
            .find(|r| {
                r["process_path_regex"][0]
                    .as_str()
                    .map(|s| s.contains("GameB"))
                    .unwrap_or(false)
            })
            .unwrap();
        assert_eq!(game_b_rule["outbound"], "SG-LowLatency-VLESS");

        assert!(!rules.iter().any(|r| r["outbound"] == "mitm-in"));
    }

    #[test]
    fn mitm_enabled_app_compiles_quic_reject_and_egress_bypass() {
        let mut config = AppConfig::sample_default();
        config.mitm.enabled = true;
        config.mitm.quic_downgrade = true;
        config.app_rules = vec![AppRule {
            id: "dev".into(),
            display_name: "Dev Chrome".into(),
            matcher: AppMatcher::ProcessName("Google Chrome".into()),
            extra_matchers: Vec::new(),
            target_outbound: "US-General-Trojan".into(),
            mitm_enabled: true,
            enabled: true,
        }];

        let compiled = SingBoxCompiler::compile(&config);
        let rules = compiled["route"]["rules"].as_array().unwrap();

        assert!(rules.iter().any(|r| {
            r["inbound"][0] == "mitm-egress-in"
                && r["auth_user"][0] == "US-General-Trojan"
                && r["outbound"] == "US-General-Trojan"
        }));

        assert!(rules.iter().any(|r| {
            r["process_name"][0] == "Google Chrome"
                && r["network"] == "udp"
                && r["port"][0] == 443
                && r["action"] == "reject"
        }));

        assert!(rules.iter().any(|r| {
            r["process_name"][0] == "Google Chrome"
                && r["network"] == "tcp"
                && r["outbound"] == "mitm-in"
        }));
    }

    #[test]
    fn compiles_singbox_114_dns_fakeip_hosts_policy_groups_and_route_rules() {
        let config = AppConfig::sample_default();
        let compiled = SingBoxCompiler::compile(&config);

        assert_eq!(compiled["dns"]["strategy"], "prefer_ipv4");
        assert_eq!(compiled["dns"]["final"], "dns-remote");
        assert_eq!(compiled["route"]["default_domain_resolver"], "dns-bootstrap");

        let dns_servers = compiled["dns"]["servers"].as_array().unwrap();
        assert!(
            dns_servers
                .iter()
                .any(|s| s["tag"] == "dns-fakeip" && s["type"] == "fakeip" && s["inet4_range"] == "198.18.0.0/15")
        );
        assert!(
            dns_servers
                .iter()
                .any(|s| s["tag"] == "dns-remote" && s["type"] == "https" && s["server"] == "1.1.1.1")
        );
        let dns_rules = compiled["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["action"] == "predefined"
                && r["answer"][0].as_str() == Some("dev.local. 300 IN A 127.0.0.1")
        }));

        let outbounds = compiled["outbounds"].as_array().unwrap();
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"] == "Proxy" && o["type"] == "selector")
        );
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"] == "Auto-Fastest" && o["type"] == "urltest")
        );
        // No legacy block/dns outbounds
        assert!(!outbounds.iter().any(|o| o["type"] == "block" || o["type"] == "dns"));

        let route_rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| {
            r["action"] == "sniff"
                || r["rules"]
                    .as_array()
                    .map(|_| r["action"] == "sniff")
                    .unwrap_or(false)
        }));
        assert!(route_rules.iter().any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns"));
        assert!(route_rules.iter().any(|r| r["action"] == "reject"));
        assert!(
            route_rules
                .iter()
                .any(|r| r["ip_cidr"][0] == "192.168.0.0/16" && r["outbound"] == "DIRECT")
        );
        // Hybrid offline fallback: when no local `.srs` cache exists, emit inline domain_suffix rules
        // so startup never stalls on remote downloads. When `.srs` files exist locally, emit `type: local`.
        assert!(
            route_rules.iter().any(|r| {
                r["domain_suffix"]
                    .as_array()
                    .map(|arr| arr.iter().any(|d| d == "bilibili.com"))
                    .unwrap_or(false)
                    && r["outbound"] == "DIRECT"
            })
        );
        let rs_dir = std::env::temp_dir().join(format!("netprism-rs-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&rs_dir);
        for name in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
            std::fs::write(rs_dir.join(name), b"SRS\x01\x00\x00\x00\x00").unwrap();
        }
        let compiled_local = SingBoxCompiler::compile_with_ruleset_dir(&config, None, Some(&rs_dir));
        let rule_sets = compiled_local["route"]["rule_set"].as_array().unwrap();
        assert!(rule_sets.iter().any(|rs| rs["tag"] == "geosite-cn" && rs["type"] == "local"));
        assert!(rule_sets.iter().any(|rs| rs["tag"] == "geoip-cn" && rs["type"] == "local"));
        assert!(rule_sets.iter().any(|rs| rs["tag"] == "geosite-category-ads-all" && rs["type"] == "local"));
        let local_rules = compiled_local["route"]["rules"].as_array().unwrap();
        assert!(local_rules.iter().any(|r| r["rule_set"][0] == "geosite-cn" && r["outbound"] == "DIRECT"));
        assert!(local_rules.iter().any(|r| r["rule_set"][0] == "geoip-cn" && r["outbound"] == "DIRECT"));
        let _ = std::fs::remove_dir_all(&rs_dir);
        assert_eq!(
            compiled["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090"
        );
    }

    #[test]
    fn evaluates_domain_cidr_app_and_policy_chain() {
        let mut config = AppConfig::sample_default();
        for m in &mut config.modules {
            m.enabled = false;
        }

        let res_domain = crate::evaluate_route(&config, "api.openai.com");
        assert_eq!(res_domain.matched_kind, "DOMAIN-SUFFIX");
        assert_eq!(res_domain.outbound, "Proxy");
        assert_eq!(
            res_domain.resolved_chain,
            vec!["Proxy", "Auto-Fastest", "JP-Game-HY2"]
        );

        let res_ip = crate::evaluate_route(&config, "192.168.1.42");
        assert_eq!(res_ip.matched_kind, "GEOIP");
        assert_eq!(res_ip.outbound, "DIRECT");

        let res_game = crate::evaluate_route(&config, "GameALauncher");
        assert_eq!(res_game.matched_kind, "APP");
        assert_eq!(res_game.outbound, "JP-Game-HY2");
    }

    #[test]
    fn compiles_and_evaluates_enabled_modules() {
        let mut config = AppConfig::sample_default();
        let res_on = crate::evaluate_route(&config, "api.anthropic.com");
        assert_eq!(res_on.matched_kind, "MODULE");
        assert_eq!(res_on.outbound, "Proxy");

        let compiled = SingBoxCompiler::compile(&config);
        let rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["domain_suffix"][0] == "claude.ai"));

        for m in &mut config.modules {
            if m.id == "mod-ai" {
                m.enabled = false;
            }
        }
        let res_off = crate::evaluate_route(&config, "api.anthropic.com");
        assert_eq!(res_off.matched_kind, "FINAL");
    }

    #[test]
    fn compiles_extra_matchers_for_multi_process_game() {
        let config = AppConfig::sample_default();
        let compiled = SingBoxCompiler::compile(&config);
        let rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["process_name"][0] == "GameALauncher" && r["outbound"] == "JP-Game-HY2"
        }));
    }

    #[test]
    fn profile_store_lifecycle() {
        let dir = std::env::temp_dir().join(format!("netprism-prof-test-{}", std::process::id()));
        let mut store = crate::ProfileStore::load_or_init(&dir);
        assert_eq!(store.profiles.len(), 1);

        let mut gaming = AppConfig::clean_default();
        gaming.nodes.push(ProxyNode {
            id: "node-real-sg".into(),
            tag: "SG-Real-HY2".into(),
            protocol: ProxyProtocol::Hysteria2,
            server: "sg.real-edge.org".into(),
            port: 8443,
            password_or_uuid: "secret".into(),
            method_or_flow: String::new(),
            tls: true,
            sni: Some("sg.real-edge.org".into()),
            reality_public_key: None,
            reality_short_id: None,
            udp: true,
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
        });
        gaming.default_outbound = "SG-Real-HY2".into();
        let entry = store.create_profile(&dir, "游戏专线", &gaming).unwrap();
        assert_eq!(store.active_id, entry.id);

        let reloaded = crate::ProfileStore::load_or_init(&dir);
        assert_eq!(reloaded.profiles.len(), 2);
        let loaded_cfg = reloaded.load_profile(&dir, &entry.id);
        assert_eq!(loaded_cfg.default_outbound, "SG-Real-HY2");

        let mut store2 = reloaded;
        assert!(store2.delete_profile(&dir, &entry.id));
        assert_eq!(store2.profiles.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compiles_zero_deadlock_tun_for_ssh_and_lan_coexistence() {
        let mut cfg = AppConfig::sample_default();
        cfg.route_rules.push(crate::model::RouteRule {
            id: "rr-ssh-port".into(),
            kind: RuleKind::Port,
            pattern: "22, 2222".into(),
            target_outbound: "DIRECT".into(),
            note: "SSH 直连".into(),
            enabled: true,
            source_id: None,
        });

        let compiled = SingBoxCompiler::compile(&cfg);
        let tun = compiled["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["strict_route"], false);
        assert!(tun["route_exclude_address"].as_array().unwrap().len() >= 4);

        let rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["ip_is_private"] == true && r["outbound"] == "DIRECT"));
        assert!(rules.iter().any(|r| {
            r["type"] == "logical"
                && r["action"] == "sniff"
                && r["rules"].as_array().map(|a| a.len() == 2).unwrap_or(false)
        }));
        assert!(rules.iter().any(|r| {
            r["port"][0] == 22 && r["port"][1] == 2222 && r["outbound"] == "DIRECT"
        }));

        let ev = crate::evaluate_route(&cfg, "my-server.com:22");
        assert_eq!(ev.matched_kind, "PORT");
        assert_eq!(ev.outbound, "DIRECT");

        // Verify clean_default ships instant-start offline Google/YouTube/AI/GitHub/SSH/CN rules & validates in sing-box.
        let clean = AppConfig::clean_default();
        assert_eq!(crate::evaluate_route(&clean, "www.youtube.com").outbound, "Proxy");
        assert!(crate::evaluate_route(&clean, "www.youtube.com").matched_pattern.contains("youtube"));
        assert_eq!(crate::evaluate_route(&clean, "www.google.com").outbound, "Proxy");
        assert!(crate::evaluate_route(&clean, "www.google.com").matched_pattern.contains("google"));
        assert_eq!(crate::evaluate_route(&clean, "api.openai.com").outbound, "Proxy");
        assert_eq!(crate::evaluate_route(&clean, "github.com").outbound, "Proxy");
        assert_eq!(crate::evaluate_route(&clean, "www.bilibili.com").outbound, "DIRECT");
        assert_eq!(crate::evaluate_route(&clean, "my-vps.com:22").outbound, "DIRECT");
        let clean_compiled = SingBoxCompiler::compile(&clean);

        if let Some(bin) = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            for (tag, val) in [("zero-deadlock", compiled), ("clean-builtins", clean_compiled)] {
                let path = std::env::temp_dir().join(format!("netprism-check-{}.json", tag));
                std::fs::write(&path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
                let out = std::process::Command::new(bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&path);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}: {}",
                    tag,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn validates_compiled_configs_with_real_singbox_if_present() {
        let singbox = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists());
        let Some(bin) = singbox else {
            return;
        };

        for (name, inbound, mitm) in [
            ("default-tun", InboundMode::Tun, false),
            ("mixed-mitm", InboundMode::Mixed, true),
            ("sysproxy-only", InboundMode::SystemProxy, false),
        ] {
            let mut cfg = AppConfig::sample_default();
            cfg.inbound_mode = inbound;
            cfg.mitm.enabled = mitm;
            let compiled = SingBoxCompiler::compile(&cfg);
            let path = std::env::temp_dir().join(format!("netprism-check-{}.json", name));
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let output = std::process::Command::new(bin)
                .args(["check", "-c"])
                .arg(&path)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                output.status.success(),
                "sing-box check failed for {}: {}",
                name,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn dangling_outbound_tags_fallback_safely_and_geoip_private_matches() {
        let mut cfg = AppConfig::sample_default();
        cfg.app_rules.push(AppRule {
            id: "stale-app".into(),
            display_name: "Stale App".into(),
            matcher: AppMatcher::ProcessName("StaleApp".into()),
            extra_matchers: Vec::new(),
            target_outbound: "DELETED-NODE-TAG".into(),
            mitm_enabled: false,
            enabled: true,
        });
        cfg.route_rules.push(crate::model::RouteRule {
            id: "stale-route".into(),
            kind: RuleKind::DomainSuffix,
            pattern: "stale.example.org".into(),
            target_outbound: "MISSING-NODE".into(),
            note: "stale".into(),
            enabled: true,
            source_id: None,
        });

        let compiled = SingBoxCompiler::compile(&cfg);
        let rules = compiled["route"]["rules"].as_array().unwrap();
        let app_r = rules
            .iter()
            .find(|r| r["process_name"][0] == "StaleApp")
            .unwrap();
        assert_eq!(app_r["outbound"], "Proxy");
        let route_r = rules
            .iter()
            .find(|r| r["domain_suffix"][0] == "stale.example.org")
            .unwrap();
        assert_eq!(route_r["outbound"], "Proxy");

        if let Some(bin) = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            let path = std::env::temp_dir().join("netprism-check-dangling-fallback.json");
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let output = std::process::Command::new(bin)
                .args(["check", "-c"])
                .arg(&path)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                output.status.success(),
                "sing-box check failed for dangling-fallback: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let clean = AppConfig::clean_default();
        let ev = crate::evaluate_route(&clean, "192.168.1.1");
        assert_eq!(ev.matched_kind, "GEOIP");
        assert_eq!(ev.outbound, "DIRECT");
    }

    fn find_singbox_bin() -> Option<std::path::PathBuf> {
        let manifest_assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/sing-box");
        let candidates = [
            manifest_assets,
            std::path::PathBuf::from("/opt/homebrew/bin/sing-box"),
            std::path::PathBuf::from("/usr/local/bin/sing-box"),
        ];
        candidates.into_iter().find(|p| p.exists())
    }

    #[test]
    fn fixes_macos_tun_name_breaks_group_cycles_and_validates_capture_all_http() {
        let mut cfg = AppConfig::sample_default();
        // 1. Add cyclic policy groups A -> B -> A
        cfg.policy_groups.push(PolicyGroup {
            id: "cyc-a".into(),
            tag: "Cycle-A".into(),
            kind: PolicyGroupKind::Select,
            members: vec!["Cycle-B".into(), "JP-Game-HY2".into()],
            selected: "Cycle-B".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 180,
            tolerance_ms: 50,
        });
        cfg.policy_groups.push(PolicyGroup {
            id: "cyc-b".into(),
            tag: "Cycle-B".into(),
            kind: PolicyGroupKind::Select,
            members: vec!["Cycle-A".into(), "DIRECT".into()],
            selected: "Cycle-A".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 180,
            tolerance_ms: 50,
        });
        // 2. Add authenticated SOCKS5, TLS HTTP, and httpupgrade VLESS
        cfg.nodes.push(ProxyNode {
            id: "auth-s5".into(),
            tag: "Auth-SOCKS5".into(),
            protocol: ProxyProtocol::Socks5,
            server: "s5.example.net".into(),
            port: 1080,
            password_or_uuid: "secret".into(),
            method_or_flow: "alice".into(),
            tls: false,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            udp: true,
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
        });
        cfg.nodes.push(ProxyNode {
            id: "hu-vless".into(),
            tag: "HU-VLESS".into(),
            protocol: ProxyProtocol::Vless,
            server: "hu.example.net".into(),
            port: 443,
            password_or_uuid: "11111111-2222-3333-4444-555555555555".into(),
            method_or_flow: String::new(),
            tls: true,
            sni: Some("hu.example.net".into()),
            reality_public_key: None,
            reality_short_id: None,
            udp: true,
            latency_ms: None,
            skip_cert_verify: false,
            network: Some("httpupgrade".into()),
            ws_path: Some("/up".into()),
            ws_host: Some("hu.example.net".into()),
            grpc_service_name: None,
            alpn: Vec::new(),
            obfs: None,
            obfs_password: None,
            alter_id: 0,
            source_id: None,
            detour: Some("Auth-SOCKS5".into()),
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
        });
        cfg.mitm.enabled = true;
        cfg.mitm.capture_all_http = true;

        let compiled_rule = SingBoxCompiler::compile(&cfg);
        if cfg!(target_os = "macos") {
            let tun = compiled_rule["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == "tun")
                .unwrap();
            assert!(
                tun.get("interface_name").is_none(),
                "macOS must omit interface_name so Darwin assigns utunN automatically"
            );
        }

        let obs = compiled_rule["outbounds"].as_array().unwrap();
        let cyc_b = obs.iter().find(|o| o["tag"] == "Cycle-B").unwrap();
        assert!(
            !cyc_b["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == "Cycle-A"),
            "Cycle-B must drop back-edge to Cycle-A"
        );
        let s5 = obs.iter().find(|o| o["tag"] == "Auth-SOCKS5").unwrap();
        assert_eq!(s5["username"], "alice");
        assert_eq!(s5["password"], "secret");
        let hu = obs.iter().find(|o| o["tag"] == "HU-VLESS").unwrap();
        assert_eq!(hu["transport"]["type"], "httpupgrade");

        let mut cfg_global = cfg.clone();
        cfg_global.mode = ProxyMode::Global;
        cfg_global.inbound_mode = InboundMode::Mixed;
        let compiled_global = SingBoxCompiler::compile(&cfg_global);
        assert!(compiled_global["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["outbound"] == "mitm-in"));

        if let Some(bin) = find_singbox_bin() {
            for (tag, val) in [("cycle-cap-rule", compiled_rule), ("cycle-cap-global", compiled_global)] {
                let path = std::env::temp_dir().join(format!("netprism-check-{}.json", tag));
                std::fs::write(&path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
                let out = std::process::Command::new(&bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&path);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}: {}",
                    tag,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn compiles_detour_chain_regex_groups_fallback_and_new_rules() {
        let mut cfg = AppConfig::sample_default();
        // Add proxy chain (detour) node + cycle guard check
        cfg.nodes[1].detour = Some("JP-Game-HY2".into());
        // Add dynamic regex policy group + fallback group
        cfg.policy_groups.push(PolicyGroup {
            id: "grp-regex-jp".into(),
            tag: "JP-Auto".into(),
            kind: PolicyGroupKind::UrlTest,
            members: Vec::new(),
            selected: "DIRECT".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: Some("JP|SG".into()),
            exclude_filter: Some("SG".into()),
            interval_secs: 60,
            tolerance_ms: 80,
        });
        cfg.policy_groups.push(PolicyGroup {
            id: "grp-fb".into(),
            tag: "FB-Group".into(),
            kind: PolicyGroupKind::Fallback,
            members: vec!["JP-Game-HY2".into(), "US-General-Trojan".into()],
            selected: "JP-Game-HY2".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 120,
            tolerance_ms: 50,
        });
        cfg.route_rules.push(crate::model::RouteRule {
            id: "rr-proc".into(),
            kind: RuleKind::ProcessName,
            pattern: "curl,wget".into(),
            target_outbound: "DIRECT".into(),
            note: "CLI".into(),
            enabled: true,
            source_id: None,
        });
        cfg.route_rules.push(crate::model::RouteRule {
            id: "rr-rs".into(),
            kind: RuleKind::RuleSet,
            pattern: "https://example.com/rules/custom.srs".into(),
            target_outbound: "Proxy".into(),
            note: "Custom RS".into(),
            enabled: true,
            source_id: None,
        });

        let compiled = SingBoxCompiler::compile(&cfg);
        let obs = compiled["outbounds"].as_array().unwrap();
        let sg = obs.iter().find(|o| o["tag"] == "SG-LowLatency-VLESS").unwrap();
        assert_eq!(sg["detour"], "JP-Game-HY2");

        let jp_auto = obs.iter().find(|o| o["tag"] == "JP-Auto").unwrap();
        assert_eq!(jp_auto["interval"], "60s");
        assert_eq!(jp_auto["tolerance"], 80);
        let jp_members: Vec<&str> = jp_auto["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(jp_members, vec!["JP-Game-HY2"]);

        let fb = obs.iter().find(|o| o["tag"] == "FB-Group").unwrap();
        assert_eq!(fb["tolerance"], 5000);

        let rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["process_name"] == json!(["curl", "wget"])));
        let rsets = compiled["route"]["rule_set"].as_array().unwrap();
        assert!(rsets
            .iter()
            .any(|rs| rs["url"] == "https://example.com/rules/custom.srs" && rs["format"] == "binary"));

        if let Some(bin) = find_singbox_bin() {
            let path = std::env::temp_dir().join("netprism-check-phase1-parity.json");
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["check", "-c"])
                .arg(&path)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                out.status.success(),
                "sing-box check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn clean_default_starts_offline_zero_warnings_and_handles_doh_local_dns() {
        let mut cfg = AppConfig::clean_default();
        // Verify instant-start builtin rules use zero remote rule_sets.
        let cache_p = std::env::temp_dir().join("netprism-test-cache.db");
        let compiled = SingBoxCompiler::compile_with_cache_path(&cfg, Some(&cache_p));
        assert!(compiled["route"].get("rule_set").is_none());
        assert_eq!(compiled["experimental"]["cache_file"]["store_fakeip"], true);
        assert_eq!(compiled["dns"]["final"], "dns-local");

        // Verify comma-separated multi-domain rule evaluation works in Rule Tester.
        let ev_yt = crate::model::evaluate_route(&cfg, "music.youtube.com");
        assert_eq!(ev_yt.outbound, "Proxy");
        let ev_cn = crate::model::evaluate_route(&cfg, "www.bilibili.com");
        assert_eq!(ev_cn.outbound, "DIRECT");

        // Verify DoH hostname in `local_dns` creates `dns-bootstrap` instead of self-reference.
        cfg.dns.local_dns = "https://dns.alidns.com/dns-query".into();
        let compiled_doh = SingBoxCompiler::compile_with_cache_path(&cfg, Some(&cache_p));
        let dns_servers = compiled_doh["dns"]["servers"].as_array().unwrap();
        assert!(dns_servers.iter().any(|s| s["tag"] == "dns-bootstrap" && s["type"] == "local"));
        let local_srv = dns_servers.iter().find(|s| s["tag"] == "dns-local").unwrap();
        assert_eq!(local_srv["domain_resolver"], "dns-bootstrap");

        if let Some(bin) = find_singbox_bin() {
            for (tag, val) in [("clean-zero-warn", compiled), ("doh-bootstrap", compiled_doh)] {
                let path = std::env::temp_dir().join(format!("netprism-check-{}.json", tag));
                std::fs::write(&path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
                let out = std::process::Command::new(&bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&path);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "sing-box check failed for {}: {}", tag, stderr);
                assert!(!stderr.contains("WARN"), "unexpected deprecation warning for {}: {}", tag, stderr);
            }
        }
    }

    #[test]
    fn live_singbox_e2e_proxy_rules_hosts_block_and_hot_switch() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        let Some(bin) = find_singbox_bin() else {
            eprintln!("skipping live sing-box test: binary not found");
            return;
        };

        fn spawn_tag_proxy(label: &'static str) -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    std::thread::spawn(move || {
                        let mut s = stream;
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("CONNECT ") {
                            let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                            let mut inner = [0u8; 4096];
                            let _ = s.read(&mut inner);
                        }
                        let body = format!("{{\"upstream\":\"{}\"}}", label);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                    });
                }
            });
            port
        }

        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in origin_listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let body = r#"{"upstream":"DIRECT-ORIGIN"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                });
            }
        });

        let up_a_port = spawn_tag_proxy("NODE-A");
        let up_b_port = spawn_tag_proxy("NODE-B");

        // Allocate unused ephemeral ports for sing-box mixed / clash / egress.
        let free_port = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mixed_port = free_port();
        let clash_port = free_port();
        let egress_port = free_port();

        let mut cfg = AppConfig::clean_default();
        cfg.mixed_port = mixed_port;
        cfg.clash_api_port = clash_port;
        cfg.mitm.egress_socks_port = egress_port;
        cfg.inbound_mode = InboundMode::SystemProxy;
        cfg.dns.fake_ip_enabled = false;
        cfg.dns.local_dns = "local".into();
        cfg.dns.hosts.push(crate::model::HostEntry {
            id: "h-direct-e2e".into(),
            domain: "direct-e2e.test".into(),
            ip: "127.0.0.1".into(),
            enabled: true,
        });
        for (id, tag, port) in [
            ("n-a", "Node-A", up_a_port),
            ("n-b", "Node-B", up_b_port),
        ] {
            cfg.nodes.push(ProxyNode {
                id: id.into(),
                tag: tag.into(),
                protocol: ProxyProtocol::Http,
                server: "127.0.0.1".into(),
                port,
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
            });
        }
        cfg.policy_groups = vec![PolicyGroup {
            id: "grp-proxy".into(),
            tag: "Proxy".into(),
            kind: PolicyGroupKind::Select,
            members: vec!["Node-A".into(), "Node-B".into(), "DIRECT".into()],
            selected: "Node-A".into(),
            test_url: "http://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 180,
            tolerance_ms: 50,
        }];
        cfg.route_rules.insert(
            0,
            crate::model::RouteRule {
                id: "rr-e2e-block".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "blocked-e2e.test".into(),
                target_outbound: "BLOCK".into(),
                note: String::new(),
                enabled: true,
                source_id: None,
            },
        );
        cfg.route_rules.insert(
            0,
            crate::model::RouteRule {
                id: "rr-e2e-direct".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "direct-e2e.test".into(),
                target_outbound: "DIRECT".into(),
                note: String::new(),
                enabled: true,
                source_id: None,
            },
        );
        cfg.route_rules.insert(
            0,
            crate::model::RouteRule {
                id: "rr-e2e-proxy".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "proxied-e2e.test".into(),
                target_outbound: "Proxy".into(),
                note: String::new(),
                enabled: true,
                source_id: None,
            },
        );

        let cache_path = std::env::temp_dir().join(format!("netprism-e2e-{}.db", std::process::id()));
        let cfg_path = std::env::temp_dir().join(format!("netprism-e2e-{}.json", std::process::id()));
        let compiled = SingBoxCompiler::compile_with_cache_path(&cfg, Some(&cache_path));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();

        let t_start = Instant::now();
        let mut child = std::process::Command::new(&bin)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sing-box");

        // Wait up to 2s for Clash API & mixed port to become ready.
        let mut ready = false;
        for _ in 0..40 {
            if TcpStream::connect(("127.0.0.1", mixed_port)).is_ok()
                && TcpStream::connect(("127.0.0.1", clash_port)).is_ok()
            {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "sing-box failed to start within 2s");
        assert!(t_start.elapsed() < Duration::from_millis(2000), "startup too slow");

        let http_via_proxy = |host_port: &str, path: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET http://{}{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host_port, path, host_port
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };

        // 1. Proxied domain routes to Node-A
        let r1 = http_via_proxy("api.proxied-e2e.test", "/hello");
        assert!(r1.contains("NODE-A"), "expected NODE-A, got: {}", r1);

        // 2. Direct domain resolves via predefined Hosts to 127.0.0.1 and connects DIRECT
        let r2 = http_via_proxy(&format!("direct-e2e.test:{}", origin_port), "/direct");
        assert!(r2.contains("DIRECT-ORIGIN"), "expected DIRECT-ORIGIN, got: {}", r2);

        // 3. Blocked domain is rejected (502/EOF/empty, never reaches upstream)
        let r3 = http_via_proxy("ads.blocked-e2e.test", "/ad.js");
        assert!(
            !r3.contains("NODE-A") && !r3.contains("NODE-B") && !r3.contains("200 OK"),
            "expected BLOCK reject, got: {}",
            r3
        );

        // 4. Hot-switch Proxy -> Node-B via Clash API with ZERO restart
        let mut api = TcpStream::connect(("127.0.0.1", clash_port)).unwrap();
        let body = r#"{"name":"Node-B"}"#;
        let put = format!(
            "PUT /proxies/Proxy HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            clash_port,
            body.len(),
            body
        );
        api.write_all(put.as_bytes()).unwrap();
        let mut api_resp = String::new();
        api.read_to_string(&mut api_resp).unwrap();
        assert!(
            api_resp.contains("204") || api_resp.contains("200"),
            "Clash API PUT /proxies/Proxy failed: {}",
            api_resp
        );

        let r4 = http_via_proxy("api.proxied-e2e.test", "/after-switch");
        assert!(r4.contains("NODE-B"), "expected NODE-B after hot switch, got: {}", r4);

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&cache_path);
    }

    #[test]
    fn compiles_per_domain_ipv4_and_ipv6_hosts_and_skips_invalid() {
        let mut cfg = AppConfig::clean_default();
        cfg.dns.hosts = vec![
            crate::HostEntry {
                id: "h1".into(),
                domain: "v4.local".into(),
                ip: "127.0.0.1".into(),
                enabled: true,
            },
            crate::HostEntry {
                id: "h2".into(),
                domain: "v6.local".into(),
                ip: "::1".into(),
                enabled: true,
            },
            crate::HostEntry {
                id: "h3".into(),
                domain: "bad.local".into(),
                ip: "not-an-ip".into(),
                enabled: true,
            },
        ];
        let compiled = SingBoxCompiler::compile(&cfg);
        let dns_rules = compiled["dns"]["rules"].as_array().unwrap();
        let predefined: Vec<&Value> = dns_rules
            .iter()
            .filter(|r| r["action"] == "predefined")
            .collect();
        assert_eq!(predefined.len(), 2, "expected 2 separate predefined host rules");
        assert_eq!(predefined[0]["domain"], json!(["v4.local"]));
        assert_eq!(predefined[0]["answer"], json!(["v4.local. 300 IN A 127.0.0.1"]));
        assert_eq!(predefined[1]["domain"], json!(["v6.local"]));
        assert_eq!(predefined[1]["answer"], json!(["v6.local. 300 IN AAAA ::1"]));

        let route_rules = compiled["route"]["rules"].as_array().unwrap();
        let resolve = route_rules.iter().find(|r| r["action"] == "resolve").unwrap();
        assert_eq!(resolve["domain"], json!(["v4.local", "v6.local"]));
    }

    #[test]
    fn normalizes_tun_route_exclude_address_and_invalid_fakeip() {
        let mut cfg = AppConfig::clean_default();
        cfg.inbound_mode = InboundMode::Tun;
        cfg.dns.fake_ip_enabled = true;
        cfg.dns.fake_ip_inet4_range = "invalid-cidr".into();
        cfg.tun.route_exclude_address = vec![
            "10.0.0.1".into(),
            "2001:db8::1".into(),
            "192.168.0.0/16".into(),
            "garbage".into(),
            "999.0.0.1/24".into(),
        ];
        let compiled = SingBoxCompiler::compile(&cfg);
        let fakeip_srv = compiled["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-fakeip")
            .unwrap();
        assert_eq!(fakeip_srv["inet4_range"], json!("198.18.0.0/15"));

        let tun = compiled["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        assert_eq!(
            tun["route_exclude_address"],
            json!(["10.0.0.1/32", "2001:db8::1/128", "192.168.0.0/16"])
        );
    }

    #[test]
    fn live_singbox_check_all_8_protocols_zero_warnings() {
        let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/sing-box");
        if !bin.exists() {
            eprintln!("skipping live_singbox_check_all_8_protocols_zero_warnings: assets/sing-box missing");
            return;
        }
        let mut cfg = AppConfig::clean_default();
        cfg.inbound_mode = InboundMode::Mixed;
        cfg.mitm.enabled = true;
        cfg.dns.fake_ip_enabled = true;
        cfg.dns.hosts = vec![
            crate::HostEntry {
                id: "h1".into(),
                domain: "v4.test".into(),
                ip: "127.0.0.1".into(),
                enabled: true,
            },
            crate::HostEntry {
                id: "h2".into(),
                domain: "v6.test".into(),
                ip: "::1".into(),
                enabled: true,
            },
        ];
        let mk = |id: &str, tag: &str, proto: ProxyProtocol, secret: &str, method: &str, tls: bool| {
            ProxyNode {
                id: id.into(),
                tag: tag.into(),
                protocol: proto,
                server: "1.1.1.1".into(),
                port: 443,
                password_or_uuid: secret.into(),
                method_or_flow: method.into(),
                tls,
                sni: tls.then(|| "example.com".into()),
                reality_public_key: None,
                reality_short_id: None,
                udp: proto.supports_udp(),
                latency_ms: None,
                skip_cert_verify: false,
                network: None,
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                alpn: if matches!(proto, ProxyProtocol::Tuic) {
                    vec!["h3".into()]
                } else {
                    Vec::new()
                },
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
        };
        let mut vless = mk("n3", "n-vless", ProxyProtocol::Vless, "11111111-1111-1111-1111-111111111111", "xtls-rprx-vision", true);
        vless.reality_public_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        vless.reality_short_id = Some("1234".into());
        let mut vmess = mk("n4", "n-vmess", ProxyProtocol::Vmess, "11111111-1111-1111-1111-111111111111", "auto", true);
        vmess.network = Some("grpc".into());
        vmess.grpc_service_name = Some("gun".into());
        let mut hy2 = mk("n5", "n-hy2", ProxyProtocol::Hysteria2, "pw", "", true);
        hy2.obfs = Some("salamander".into());
        hy2.obfs_password = Some("obfs".into());
        let mut tr = mk("n2", "n-tr", ProxyProtocol::Trojan, "pw", "", true);
        tr.network = Some("ws".into());
        tr.ws_path = Some("/ws".into());
        tr.ws_host = Some("example.com".into());

        let mut wg = mk("n9", "n-wg", ProxyProtocol::WireGuard, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "", false);
        wg.port = 2408;
        wg.wg_peer_public_key = Some("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into());
        wg.wg_local_address = Some("172.16.0.2/32".into());
        wg.wg_mtu = Some(1280);
        let mut ssh = mk("n10", "n-ssh", ProxyProtocol::Ssh, "secret", "root", false);
        ssh.port = 22;

        cfg.nodes = vec![
            mk("n1", "n-ss", ProxyProtocol::Shadowsocks, "pw", "aes-256-gcm", false),
            tr,
            vless,
            vmess,
            hy2,
            mk("n6", "n-tuic", ProxyProtocol::Tuic, "11111111-1111-1111-1111-111111111111", "pw", true),
            mk("n7", "n-socks", ProxyProtocol::Socks5, "p", "u", false),
            mk("n8", "n-http", ProxyProtocol::Http, "p", "u", true),
            wg,
            ssh,
        ];
        if let Some(g) = cfg.policy_groups.iter_mut().find(|g| g.tag == "Proxy") {
            g.members = cfg.nodes.iter().map(|n| n.tag.clone()).collect();
            g.selected = "n-ss".into();
        }
        let cache_path = std::env::temp_dir().join(format!("netprism-8p-{}.db", std::process::id()));
        let cfg_path = std::env::temp_dir().join(format!("netprism-8p-{}.json", std::process::id()));
        let compiled = SingBoxCompiler::compile_with_cache_path(&cfg, Some(&cache_path));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&cache_path);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "sing-box check failed: {}", stderr);
        assert!(stderr.trim().is_empty(), "expected zero deprecation warnings, got: {}", stderr);
    }

    #[test]
    fn skips_invalid_reality_public_key_and_emits_region_groups_and_offline_srs_fallback() {
        let mut cfg = AppConfig::clean_default();
        // Valid SG node
        let mut good_sg = ProxyNode::direct();
        good_sg.id = "sg-1".into();
        good_sg.tag = "🇸🇬 新加坡高速01".into();
        good_sg.protocol = ProxyProtocol::Trojan;
        good_sg.server = "sg.real.example".into();
        good_sg.port = 443;
        good_sg.password_or_uuid = "secret".into();
        good_sg.tls = true;
        // Broken Reality VLESS node with invalid public_key (must be skipped, never crash sing-box!)
        let mut bad_vless = ProxyNode::direct();
        bad_vless.id = "bad-1".into();
        bad_vless.tag = "Bad-Reality".into();
        bad_vless.protocol = ProxyProtocol::Vless;
        bad_vless.server = "bad.real.example".into();
        bad_vless.port = 443;
        bad_vless.password_or_uuid = "11111111-2222-3333-4444-555555555555".into();
        bad_vless.tls = true;
        bad_vless.reality_public_key = Some("not-a-valid-32byte-key".into());
        cfg.nodes.push(good_sg);
        cfg.nodes.push(bad_vless);

        // Route TikTok specifically to the dynamic SG region-fastest outbound
        if let Some(tt) = cfg.route_rules.iter_mut().find(|r| r.pattern == "tiktok") {
            tt.target_outbound = "🇸🇬 新加坡 · 自动最快".into();
        }

        let compiled = SingBoxCompiler::compile(&cfg);
        let obs = compiled["outbounds"].as_array().unwrap();
        assert!(!obs.iter().any(|o| o["tag"] == "Bad-Reality"));
        assert!(obs.iter().any(|o| o["tag"] == "🇸🇬 新加坡 · 自动最快" && o["type"] == "urltest"));
        assert!(compiled["route"].get("rule_set").is_none(), "offline fallback must not emit remote GitHub rule_set");
        let rules = compiled["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["outbound"] == "🇸🇬 新加坡 · 自动最快"
                && r["domain_suffix"].as_array().map(|a| a.iter().any(|v| v == "tiktok.com")).unwrap_or(false)
        }));
    }

    #[test]
    fn audit_protocol_hardening_short_id_srs_dedup_cycle_and_dns() {
        // 1. Reality short_id sanitizer prevents Go panic (>16 hex) & odd-length FATAL.
        assert_eq!(sanitize_reality_short_id("123"), Some("0123".into()));
        assert_eq!(sanitize_reality_short_id("ABCD"), Some("abcd".into()));
        assert_eq!(sanitize_reality_short_id("010203040506070809"), None);
        assert_eq!(sanitize_reality_short_id("zzzz"), None);

        // 2. Corrupt/non-SRS file must fail magic header check.
        let tmp = std::env::temp_dir().join(format!("netprism-bad-srs-{}", std::process::id()));
        std::fs::write(&tmp, b"<html>404 not found</html>").unwrap();
        assert!(!is_valid_local_srs(&tmp));
        std::fs::write(&tmp, b"SRS\x02\x00\x00").unwrap();
        assert!(is_valid_local_srs(&tmp));
        let _ = std::fs::remove_file(&tmp);

        // 3. SS empty password, invalid cipher, bad SS-2022 key len rejected; valid ones kept.
        let mut cfg = AppConfig::clean_default();
        let mut ss_empty = ProxyNode::direct();
        ss_empty.id = "ss-empty".into();
        ss_empty.tag = "SS-Empty".into();
        ss_empty.protocol = ProxyProtocol::Shadowsocks;
        ss_empty.server = "ss.example.com".into();
        ss_empty.port = 8388;
        ss_empty.method_or_flow = "aes-256-gcm".into();
        assert!(!is_node_compilable(&cfg, &ss_empty));

        let mut ss_bad_cipher = ss_empty.clone();
        ss_bad_cipher.password_or_uuid = "pw".into();
        ss_bad_cipher.method_or_flow = "bf-cfb".into();
        assert!(!is_node_compilable(&cfg, &ss_bad_cipher));

        let mut ss2022_bad = ss_empty.clone();
        ss2022_bad.method_or_flow = "2022-blake3-aes-128-gcm".into();
        ss2022_bad.password_or_uuid = "short".into();
        assert!(!is_node_compilable(&cfg, &ss2022_bad));

        // 4. VMess chacha20-ietf-poly1305 -> chacha20-poly1305; VLESS legacy flow stripped; HY2 invalid obfs omitted.
        assert_eq!(normalize_vmess_security("chacha20-ietf-poly1305"), "chacha20-poly1305");
        let mut vless = ProxyNode::direct();
        vless.tag = "VLESS-Legacy".into();
        vless.protocol = ProxyProtocol::Vless;
        vless.server = "v.example.com".into();
        vless.port = 443;
        vless.password_or_uuid = "11111111-2222-3333-4444-555555555555".into();
        vless.method_or_flow = "xtls-rprx-direct".into();
        let compiled_vless = compile_node(&vless, None);
        assert!(compiled_vless.get("flow").is_none());

        let mut hy2 = ProxyNode::direct();
        hy2.tag = "HY2-Obfs".into();
        hy2.protocol = ProxyProtocol::Hysteria2;
        hy2.server = "h.example.com".into();
        hy2.port = 443;
        hy2.password_or_uuid = "pw".into();
        hy2.obfs = Some("plain".into());
        assert!(compile_node(&hy2, None).get("obfs").is_none());

        // 5. Circular detour through PolicyGroup rejected.
        vless.detour = Some("Proxy".into());
        cfg.nodes.push(vless.clone());
        if let Some(p) = cfg.policy_groups.iter_mut().find(|g| g.tag == "Proxy") {
            p.members.push("VLESS-Legacy".into());
        }
        let valid = valid_outbound_tags(&cfg);
        assert!(valid_detour_for_node(&vless, &cfg, &valid).is_none());

        // 6. Fake-IP gated off in SystemProxy mode; /31 rejected by validator.
        assert!(!is_valid_fakeip_ipv4_cidr("198.18.0.0/31"));
        assert!(is_valid_fakeip_ipv4_cidr("198.18.0.0/15"));
        cfg.inbound_mode = InboundMode::SystemProxy;
        cfg.dns.fake_ip_enabled = true;
        let compiled_sys = SingBoxCompiler::compile(&cfg);
        let servers = compiled_sys["dns"]["servers"].as_array().unwrap();
        assert!(!servers.iter().any(|s| s["tag"] == "dns-fakeip"));
        assert_eq!(compiled_sys["log"]["level"], "info");
    }

    #[test]
    fn live_singbox_run_starts_cleanly_with_large_urltest_interval_and_region_groups() {
        let mut cfg = AppConfig::clean_default();
        cfg.inbound_mode = InboundMode::SystemProxy;
        cfg.mixed_port = 18791;
        cfg.clash_api_port = 19791;
        cfg.mitm.egress_socks_port = 18991;
        let mut sg = ProxyNode::direct();
        sg.id = "sg-1".into();
        sg.tag = "SG-Test-Trojan".into();
        sg.protocol = ProxyProtocol::Trojan;
        sg.server = "sg.example.org".into();
        sg.port = 443;
        sg.password_or_uuid = "secret".into();
        sg.tls = true;
        cfg.nodes.push(sg);
        cfg.policy_groups.push(PolicyGroup {
            id: "grp-legacy-auto".into(),
            tag: "自动选择".into(),
            kind: PolicyGroupKind::UrlTest,
            members: vec!["SG-Test-Trojan".into()],
            selected: "SG-Test-Trojan".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 3600,
            tolerance_ms: 50,
        });
        cfg.policy_groups.push(PolicyGroup {
            id: "grp-legacy-fb".into(),
            tag: "故障转移".into(),
            kind: PolicyGroupKind::Fallback,
            members: vec!["SG-Test-Trojan".into()],
            selected: "SG-Test-Trojan".into(),
            test_url: "https://www.gstatic.com/generate_204".into(),
            include_filter: None,
            exclude_filter: None,
            interval_secs: 86400,
            tolerance_ms: 50,
        });
        let compiled = SingBoxCompiler::compile(&cfg);
        let obs = compiled["outbounds"].as_array().unwrap();
        let auto_g = obs.iter().find(|o| o["tag"] == "自动选择").unwrap();
        assert_eq!(auto_g["interval"], "1800s");
        assert_eq!(auto_g["idle_timeout"], "3600s");
        let fb_g = obs.iter().find(|o| o["tag"] == "故障转移").unwrap();
        assert_eq!(fb_g["interval"], "1800s");
        assert_eq!(fb_g["idle_timeout"], "3600s");

        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/sing-box");
        if !bin.exists() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("netprism-live-urltest-{}.json", std::process::id()));
        std::fs::write(&tmp, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
        let mut child = std::process::Command::new(&bin)
            .args(["run", "-c"])
            .arg(&tmp)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sing-box");
        std::thread::sleep(std::time::Duration::from_millis(600));
        let exited = child.try_wait().expect("try_wait");
        if exited.is_some() {
            let out = child.wait_with_output().unwrap();
            let _ = std::fs::remove_file(&tmp);
            panic!(
                "sing-box exited early ({:?}): {}",
                exited,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn live_singbox_check_flowercloud_ss_obfs_utls_ws_hy2_tuic_and_tun_mixed() {
        let mut cfg = AppConfig::clean_default();
        cfg.inbound_mode = InboundMode::Tun;
        cfg.dns.local_dns = "local".into();

        let mut ss_obfs = ProxyNode::direct();
        ss_obfs.id = "ss-obfs".into();
        ss_obfs.tag = "HK-SS-Obfs".into();
        ss_obfs.protocol = ProxyProtocol::Shadowsocks;
        ss_obfs.server = "hk.flower.example".into();
        ss_obfs.port = 443;
        ss_obfs.method_or_flow = "aes-128-gcm".into();
        ss_obfs.password_or_uuid = "secret".into();
        ss_obfs.plugin = Some("obfs-local".into());
        ss_obfs.plugin_opts = Some("obfs=tls;obfs-host=www.bing.com".into());
        ss_obfs.udp_over_tcp = true;

        let mut tr_ws = ProxyNode::direct();
        tr_ws.id = "tr-ws".into();
        tr_ws.tag = "JP-Trojan-WS".into();
        tr_ws.protocol = ProxyProtocol::Trojan;
        tr_ws.server = "jp.flower.example".into();
        tr_ws.port = 443;
        tr_ws.password_or_uuid = "pw".into();
        tr_ws.tls = true;
        tr_ws.ws_host = Some("cdn.flower.example".into());
        tr_ws.network = Some("ws".into());
        tr_ws.ws_path = Some("/ws".into());
        tr_ws.ws_max_early_data = Some(2048);
        tr_ws.client_fingerprint = Some("chrome".into());

        let mut hy2 = ProxyNode::direct();
        hy2.id = "hy2-mbps".into();
        hy2.tag = "SG-HY2".into();
        hy2.protocol = ProxyProtocol::Hysteria2;
        hy2.server = "sg.flower.example".into();
        hy2.port = 8443;
        hy2.password_or_uuid = "pw".into();
        hy2.tls = true;
        hy2.client_fingerprint = Some("chrome".into()); // MUST be omitted for QUIC!
        hy2.hy2_up_mbps = Some(50);
        hy2.hy2_down_mbps = Some(300);

        let mut tuic = ProxyNode::direct();
        tuic.id = "tuic-bbr".into();
        tuic.tag = "US-TUIC".into();
        tuic.protocol = ProxyProtocol::Tuic;
        tuic.server = "us.flower.example".into();
        tuic.port = 8443;
        tuic.password_or_uuid = "11111111-1111-1111-1111-111111111111".into();
        tuic.method_or_flow = "pw".into();
        tuic.tls = true;
        tuic.client_fingerprint = Some("safari".into()); // MUST be omitted for QUIC!
        tuic.tuic_congestion = Some("bbr".into());

        cfg.nodes.extend([ss_obfs, tr_ws, hy2, tuic]);
        let compiled = SingBoxCompiler::compile(&cfg);

        // Verify `mixed-in` is always emitted even in pure TUN mode.
        let inbounds = compiled["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().any(|i| i["tag"] == "mixed-in" && i["type"] == "mixed"));

        let obs = compiled["outbounds"].as_array().unwrap();
        let ss_j = obs.iter().find(|o| o["tag"] == "HK-SS-Obfs").unwrap();
        assert_eq!(ss_j["plugin"], "obfs-local");
        assert_eq!(ss_j["plugin_opts"], "obfs=tls;obfs-host=www.bing.com");
        assert_eq!(ss_j["udp_over_tcp"], true);

        let tr_j = obs.iter().find(|o| o["tag"] == "JP-Trojan-WS").unwrap();
        assert_eq!(tr_j["tls"]["server_name"], "cdn.flower.example"); // fallback to ws_host
        assert_eq!(tr_j["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(tr_j["transport"]["max_early_data"], 2048);

        let hy_j = obs.iter().find(|o| o["tag"] == "SG-HY2").unwrap();
        assert_eq!(hy_j["up_mbps"], 50);
        assert_eq!(hy_j["down_mbps"], 300);
        assert!(hy_j["tls"].get("utls").is_none());

        let tuic_j = obs.iter().find(|o| o["tag"] == "US-TUIC").unwrap();
        assert_eq!(tuic_j["congestion_control"], "bbr");
        assert!(tuic_j["tls"].get("utls").is_none());

        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/sing-box");
        if !bin.exists() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("netprism-flower-check-{}.json", std::process::id()));
        std::fs::write(&tmp, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn live_singbox_check_udp_false_network_tcp_and_sanitized_fakeip_filter() {
        let mut cfg = AppConfig::clean_default();
        cfg.inbound_mode = InboundMode::Mixed;
        cfg.dns.fake_ip_enabled = true;
        cfg.dns.fake_ip_exclude.extend([
            "+.msftconnecttest.com".into(),
            "*.lan".into(),
            "time.*.com".into(),
            ".apple.com".into(),
        ]);

        let mut ss_tcp_only = ProxyNode::direct();
        ss_tcp_only.id = "ss-tcp-only".into();
        ss_tcp_only.tag = "IEPL-HK-01".into();
        ss_tcp_only.protocol = ProxyProtocol::Shadowsocks;
        ss_tcp_only.server = "relay.example.org".into();
        ss_tcp_only.port = 10086;
        ss_tcp_only.method_or_flow = "aes-128-gcm".into();
        ss_tcp_only.password_or_uuid = "synthetic-test-secret".into();
        ss_tcp_only.plugin = Some("obfs".into());
        ss_tcp_only.plugin_opts = Some("obfs=http;obfs-host=example.com".into());
        ss_tcp_only.udp = false;

        cfg.nodes.push(ss_tcp_only);
        let compiled = SingBoxCompiler::compile(&cfg);

        // Smart-DNS / GeoDNS protection: proxy servers ALWAYS resolve via system ISP DNS
        assert_eq!(compiled["route"]["default_domain_resolver"], "dns-bootstrap");
        let ss = compiled["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "IEPL-HK-01")
            .unwrap();
        assert_eq!(ss["plugin"], "obfs-local");
        assert_eq!(ss["network"], "tcp");

        // Verify fake-ip-filter wildcards are sanitized cleanly
        let dns_rules = compiled["dns"]["rules"].as_array().unwrap();
        let excl_rule = dns_rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some() && r["inbound"] == json!(["tun-in"]))
            .unwrap();
        let suffixes: Vec<&str> = excl_rule["domain_suffix"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(suffixes.contains(&"msftconnecttest.com"));
        assert!(suffixes.contains(&"apple.com"));
        assert!(suffixes.iter().all(|s| !s.contains('*') && !s.starts_with('+')));

        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/sing-box");
        if !bin.exists() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!(
            "netprism-v24-check-{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn live_singbox_check_latency_probe_config_includes_disabled_sub_and_independent_cache() {
        let mut cfg = AppConfig::clean_default();
        cfg.subscriptions.push(crate::model::SubscriptionSource {
            id: "sub-paused".into(),
            name: "Paused Airport".into(),
            url: "https://sub.example.invalid/clash.yaml".into(),
            last_updated: "00:00:00".into(),
            last_updated_unix: 0,
            node_count: 1,
            upload_bytes: 0,
            download_bytes: 0,
            total_bytes: 0,
            expire_unix: 0,
            update_interval_hours: 0,
            home_url: None,
            include_regex: None,
            exclude_regex: None,
            rename_from: None,
            rename_to: None,
            enabled: false, // paused!
            is_local: false,
            raw_file_path: None,
        });

        let mut ss = ProxyNode::direct();
        ss.id = "ss-probe".into();
        ss.tag = "🇭🇰 香港测试 IEPL 1".into();
        ss.protocol = ProxyProtocol::Shadowsocks;
        ss.server = "relay.example.invalid".into();
        ss.port = 10011;
        ss.method_or_flow = "aes-128-gcm".into();
        ss.password_or_uuid = "synthetic-probe-pass".into();
        ss.plugin = Some("obfs".into());
        ss.plugin_opts = Some("obfs=http;obfs-host=fake.example.com".into());
        ss.udp = false;
        ss.source_id = Some("sub-paused".into());

        let probe = SingBoxCompiler::compile_latency_probe_config(&cfg, &[ss], 18991, 19991);
        assert_eq!(probe["route"]["default_domain_resolver"], "dns-bootstrap");
        let obs = probe["outbounds"].as_array().unwrap();
        let ss_j = obs.iter().find(|o| o["tag"] == "🇭🇰 香港测试 IEPL 1").unwrap();
        assert_eq!(ss_j["plugin"], "obfs-local");
        assert_eq!(ss_j["plugin_opts"], "obfs=http;obfs-host=fake.example.com");
        assert_eq!(ss_j["network"], "tcp");

        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/sing-box");
        if !bin.exists() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!(
            "netprism-probe-check-{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp, serde_json::to_string_pretty(&probe).unwrap()).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .expect("run sing-box check");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "probe sing-box check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
