use crate::model::{
    AppConfig, HostEntry, PolicyGroup, PolicyGroupKind, ProxyNode, ProxyProtocol, RouteRule,
    RuleKind,
};
use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use regex::Regex;
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::collections::{HashMap, HashSet};
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct ParsedSubscription {
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<PolicyGroup>,
    pub rules: Vec<RouteRule>,
    pub proxy_provider_urls: Vec<String>,
    pub hosts: Vec<HostEntry>,
    pub fake_ip_excludes: Vec<String>,
}

/// Cleans pasted subscription input: trims whitespace/quotes/backticks and unwraps
/// common deep links (`clash://install-config?url=...`, `sing-box://import-remote-profile?url=...`,
/// `shadowrocket://...`, `sub://BASE64`).
pub fn normalize_subscription_input(raw: &str) -> String {
    let mut s = raw
        .trim_start_matches('\u{feff}')
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
        .trim()
        .to_string();

    let lower = s.to_ascii_lowercase();
    if lower.starts_with("clash://")
        || lower.starts_with("clashmeta://")
        || lower.starts_with("mihomo://")
        || lower.starts_with("sing-box://")
        || lower.starts_with("surge://")
        || lower.starts_with("shadowrocket://")
    {
        if let Ok(parsed) = Url::parse(&s) {
            for (k, v) in parsed.query_pairs() {
                if k == "url" || k == "sub" {
                    let candidate = v.trim().to_string();
                    if candidate.starts_with("http://") || candidate.starts_with("https://") {
                        return candidate;
                    }
                }
            }
        }
    }

    if let Some(rest) = s
        .strip_prefix("sub://")
        .or_else(|| s.strip_prefix("SUB://"))
    {
        let payload = rest.split('#').next().unwrap_or(rest).trim();
        if let Some(decoded) = decode_base64_flexible(payload) {
            let trimmed = decoded.trim().to_string();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                return trimmed;
            }
            s = trimmed;
        }
    }

    s
}

/// Parses a proxy subscription payload from:
/// - Surge `.conf` (`[Proxy]` section)
/// - Clash / Mihomo YAML (`proxies:` section, forgiving per-node parser + slice fallback)
/// - sing-box JSON (`outbounds: [...]`)
/// - Plain URI list (`ss://`, `vmess://`, `trojan://`, `vless://`, `hysteria2://`, `hy2://`, `tuic://`, `socks5://`, `http://`, `https://`)
/// - Base64-encoded payload (recursively decoded into any format above)
pub fn parse_subscription(input: &str) -> Result<Vec<ProxyNode>> {
    Ok(parse_subscription_bundle(input)?.nodes)
}

/// Parses both proxy nodes AND policy groups (`proxy-groups:` in Clash YAML / `[Proxy Group]` in Surge).
pub fn parse_subscription_bundle(input: &str) -> Result<ParsedSubscription> {
    let mut bundle = parse_subscription_inner(input, 0)?;
    deduplicate_tags(&mut bundle.nodes);
    filter_and_sanitize_groups(&mut bundle);
    Ok(bundle)
}

fn filter_and_sanitize_groups(bundle: &mut ParsedSubscription) {
    let node_tags: HashSet<String> = bundle.nodes.iter().map(|n| n.tag.clone()).collect();
    let group_tags: HashSet<String> = bundle.groups.iter().map(|g| g.tag.clone()).collect();
    let mut kept = Vec::new();
    let mut seen_g = HashSet::new();

    for mut g in bundle.groups.drain(..) {
        if g.tag.trim().is_empty() || !seen_g.insert(g.tag.clone()) {
            continue;
        }
        let mut members = Vec::new();
        let mut seen_m = HashSet::new();
        for m in g.members.drain(..) {
            let norm = if m.eq_ignore_ascii_case("REJECT") || m.eq_ignore_ascii_case("REJECT-DROP")
            {
                "BLOCK".to_string()
            } else if m.eq_ignore_ascii_case("DIRECT") {
                "DIRECT".to_string()
            } else {
                m
            };
            if norm == g.tag {
                continue;
            }
            if (norm == "DIRECT"
                || norm == "BLOCK"
                || node_tags.contains(&norm)
                || group_tags.contains(&norm))
                && seen_m.insert(norm.clone())
            {
                members.push(norm);
            }
        }
        if members.is_empty() && g.include_filter.is_none() && g.exclude_filter.is_none() {
            continue;
        }
        g.selected = members
            .first()
            .cloned()
            .unwrap_or_else(|| "DIRECT".into());
        g.members = members;
        kept.push(g);
    }
    bundle.groups = kept;
}

fn parse_subscription_inner(input: &str, depth: usize) -> Result<ParsedSubscription> {
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(ParsedSubscription::default());
    }

    // 1. Surge [Proxy] / [Proxy Group] / [Rule] section
    if trimmed.contains("[Proxy]") || trimmed.contains("[proxy]") {
        let nodes = parse_surge_conf(trimmed);
        if !nodes.is_empty() {
            let groups = parse_surge_groups(trimmed);
            let rules = parse_surge_rules(trimmed);
            return Ok(ParsedSubscription {
                nodes,
                groups,
                rules,
                proxy_provider_urls: Vec::new(),
                hosts: Vec::new(),
                fake_ip_excludes: Vec::new(),
            });
        }
    }

    // 2. sing-box JSON (`{"outbounds": [...]}` / `{"endpoints": [...]}` / `[...]` / single outbound object)
    if (trimmed.starts_with('{')
        && (trimmed.contains("\"outbounds\"")
            || trimmed.contains("\"endpoints\"")
            || (trimmed.contains("\"type\"")
                && (trimmed.contains("\"server\"") || trimmed.contains("\"peers\"")))))
        || (trimmed.starts_with('[') && trimmed.contains("\"type\""))
    {
        if let Ok(nodes) = parse_singbox_json(trimmed) {
            if !nodes.is_empty() {
                return Ok(ParsedSubscription {
                    nodes,
                    groups: Vec::new(),
                    rules: Vec::new(),
                    proxy_provider_urls: Vec::new(),
                    hosts: Vec::new(),
                    fake_ip_excludes: Vec::new(),
                });
            }
        }
    }

    // 3. Clash / Mihomo YAML (forgiving Value parser + proxies/proxy-providers slice fallback)
    if trimmed.contains("proxies:") || trimmed.contains("proxy-providers:") {
        let bundle = parse_clash_yaml_bundle(trimmed);
        if !bundle.nodes.is_empty() || !bundle.proxy_provider_urls.is_empty() {
            return Ok(bundle);
        }
    }

    // 4. Plain URI list
    let uri_nodes = parse_uri_lines(trimmed);
    if !uri_nodes.is_empty() {
        return Ok(ParsedSubscription {
            nodes: uri_nodes,
            groups: Vec::new(),
            rules: Vec::new(),
            proxy_provider_urls: Vec::new(),
            hosts: Vec::new(),
            fake_ip_excludes: Vec::new(),
        });
    }

    // 5. Recursive Base64 decode (handles standard, URL-safe, unpadded, line-wrapped, percent-encoded)
    if depth < 2 {
        let unescaped = if trimmed.contains('%') && !trimmed.contains("://") {
            percent_decode_lossy(trimmed)
        } else {
            trimmed.to_string()
        };
        if let Some(decoded) = decode_base64_flexible(&unescaped) {
            if decoded.trim() != trimmed {
                if let Ok(bundle) = parse_subscription_inner(&decoded, depth + 1) {
                    if !bundle.nodes.is_empty() {
                        return Ok(bundle);
                    }
                }
            }
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        bail!("服务器返回了 HTML 页面（可能触发防盗链、人机验证或订阅链接已失效）");
    }

    bail!("未能识别订阅格式，仅支持 Surge [Proxy]、Clash YAML、sing-box JSON 或常见节点链接")
}

fn deduplicate_tags(nodes: &mut [ProxyNode]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for node in nodes.iter_mut() {
        let base = node.tag.trim().to_string();
        let entry = counts.entry(base.clone()).or_insert(0);
        *entry += 1;
        if *entry > 1 {
            node.tag = format!("{} #{}", base, *entry);
        } else {
            node.tag = base;
        }
    }
}

/// Sub-Store-style subscription cleanup pipeline:
/// 1. Optional `include_re` (keep matching node tags)
/// 2. Optional `exclude_re` (drop matching node tags)
/// 3. Optional regex/literal rename (`rename_from` -> `rename_to`)
/// 4. Deduplicate exact `(protocol, server, port, tag)` collisions cleanly.
pub fn apply_subscription_pipeline(
    nodes: Vec<ProxyNode>,
    include_re: Option<&str>,
    exclude_re: Option<&str>,
    rename_from: Option<&str>,
    rename_to: Option<&str>,
) -> Vec<ProxyNode> {
    let inc = include_re
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|p| Regex::new(&format!("(?i){}", p)).ok().or_else(|| Regex::new(p).ok()));
    let exc = exclude_re
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|p| Regex::new(&format!("(?i){}", p)).ok().or_else(|| Regex::new(p).ok()));
    let ren = rename_from
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|p| Regex::new(p).ok());
    let rep = rename_to.unwrap_or("");

    let mut seen_exact = HashSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for mut node in nodes {
        if let Some(ref re) = inc {
            if !re.is_match(&node.tag) {
                continue;
            }
        }
        if let Some(ref re) = exc {
            if re.is_match(&node.tag) {
                continue;
            }
        }
        if let Some(ref re) = ren {
            let next = re.replace_all(&node.tag, rep).trim().to_string();
            if !next.is_empty() {
                node.tag = next;
            }
        }
        if !matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
            let key = (
                node.protocol.short_label().to_string(),
                node.server.to_ascii_lowercase(),
                node.port,
                node.password_or_uuid.clone(),
                node.method_or_flow.clone(),
                node.sni.clone().unwrap_or_default(),
                node.ws_path.clone().unwrap_or_default(),
                node.ws_host.clone().unwrap_or_default(),
                node.grpc_service_name.clone().unwrap_or_default(),
            );
            if !seen_exact.insert(key) {
                continue;
            }
        }
        out.push(node);
    }
    deduplicate_tags(&mut out);
    out
}

fn empty_node(tag: String, protocol: ProxyProtocol, server: String, port: u16) -> ProxyNode {
    ProxyNode {
        id: Uuid::new_v4().to_string(),
        tag,
        protocol,
        server,
        port,
        password_or_uuid: String::new(),
        method_or_flow: String::new(),
        tls: false,
        sni: None,
        reality_public_key: None,
        reality_short_id: None,
        udp: protocol.supports_udp(),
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

// =========================================================================
// 1. Surge [Proxy] Parser
// =========================================================================

fn parse_surge_conf(input: &str) -> Vec<ProxyNode> {
    let mut in_proxy = false;
    let mut nodes = Vec::new();

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy = line.eq_ignore_ascii_case("[Proxy]");
            continue;
        }
        if !in_proxy {
            continue;
        }
        let Some((name, spec)) = line.split_once('=') else {
            continue;
        };
        let parts: Vec<&str> = spec.split(',').map(|s| s.trim()).collect();
        if parts.len() < 3 {
            continue;
        }
        let proto_raw = parts[0].to_ascii_lowercase();
        let proto = match proto_raw.as_str() {
            "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
            "trojan" => ProxyProtocol::Trojan,
            "vless" => ProxyProtocol::Vless,
            "vmess" => ProxyProtocol::Vmess,
            "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
            "tuic" => ProxyProtocol::Tuic,
            "socks5" | "socks5-tls" => ProxyProtocol::Socks5,
            "http" | "https" => ProxyProtocol::Http,
            "direct" => {
                nodes.push(ProxyNode::direct());
                continue;
            }
            "reject" => {
                nodes.push(ProxyNode::block());
                continue;
            }
            _ => continue,
        };
        let server = parts[1].to_string();
        let Ok(port) = parts[2].parse::<u16>() else {
            continue;
        };

        let mut node = empty_node(name.trim().to_string(), proto, server, port);
        node.tls = matches!(
            proto,
            ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Vless | ProxyProtocol::Tuic
        ) || proto_raw.contains("tls")
            || proto_raw == "https";

        for kv in &parts[3..] {
            if let Some((k, v)) = kv.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                match k.as_str() {
                    "password" | "uuid" => {
                        node.password_or_uuid = v.to_string();
                    }
                    "username" => {
                        if matches!(proto, ProxyProtocol::Socks5 | ProxyProtocol::Http) {
                            node.method_or_flow = v.to_string();
                        } else if node.password_or_uuid.is_empty() {
                            node.password_or_uuid = v.to_string();
                        }
                    }
                    "encrypt-method" | "method" => node.method_or_flow = v.to_string(),
                    "sni" => node.sni = Some(v.to_string()),
                    "tls" => node.tls = v.eq_ignore_ascii_case("true"),
                    "udp-relay" => node.udp = v.eq_ignore_ascii_case("true"),
                    "skip-cert-verify" => node.skip_cert_verify = v.eq_ignore_ascii_case("true"),
                    "ws" if v.eq_ignore_ascii_case("true") => node.network = Some("ws".into()),
                    "ws-path" => {
                        node.network = Some("ws".into());
                        node.ws_path = Some(v.to_string());
                    }
                    "ws-headers" => {
                        for pair in v.split('|') {
                            if let Some((hk, hv)) = pair.split_once(':') {
                                if hk.trim().eq_ignore_ascii_case("host") {
                                    node.ws_host = Some(hv.trim().to_string());
                                }
                            }
                        }
                    }
                    "underlying-proxy" | "detour" => {
                        if !v.is_empty() {
                            node.detour = Some(v.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }

        nodes.push(node);
    }

    nodes
}

// =========================================================================
// 2. sing-box JSON Parser
// =========================================================================

fn parse_singbox_json(input: &str) -> Result<Vec<ProxyNode>> {
    let val: JsonValue = serde_json::from_str(input)?;
    let mut items: Vec<&JsonValue> = Vec::new();
    match &val {
        JsonValue::Array(arr) => items.extend(arr.iter()),
        JsonValue::Object(map) => {
            if let Some(arr) = map.get("outbounds").and_then(|v| v.as_array()) {
                items.extend(arr.iter());
            }
            if let Some(arr) = map.get("endpoints").and_then(|v| v.as_array()) {
                items.extend(arr.iter());
            }
            if items.is_empty() && map.get("type").and_then(|v| v.as_str()).is_some() {
                items.push(&val);
            }
        }
        _ => return Ok(Vec::new()),
    }
    let mut nodes = Vec::new();
    for ob in items {
        let Some(typ) = ob.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        let protocol = match typ.to_ascii_lowercase().as_str() {
            "shadowsocks" | "ss" => ProxyProtocol::Shadowsocks,
            "trojan" => ProxyProtocol::Trojan,
            "vless" => ProxyProtocol::Vless,
            "vmess" => ProxyProtocol::Vmess,
            "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
            "tuic" => ProxyProtocol::Tuic,
            "socks" | "socks5" => ProxyProtocol::Socks5,
            "http" => ProxyProtocol::Http,
            "ssh" => ProxyProtocol::Ssh,
            "wireguard" | "wg" => ProxyProtocol::WireGuard,
            _ => continue,
        };
        let (server, port, peer_pubkey) = if protocol == ProxyProtocol::WireGuard {
            if let Some(first_peer) = ob
                .get("peers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let srv = json_str(first_peer.get("address"))
                    .or_else(|| json_str(first_peer.get("server")))
                    .or_else(|| json_str(ob.get("server")));
                let prt = json_u16(first_peer.get("port"))
                    .or_else(|| json_u16(ob.get("server_port")));
                let pk = json_str(first_peer.get("public_key"))
                    .or_else(|| json_str(ob.get("peer_public_key")));
                let (Some(srv), Some(prt)) = (srv, prt) else {
                    continue;
                };
                (srv, prt, pk)
            } else {
                let (Some(srv), Some(prt)) =
                    (json_str(ob.get("server")), json_u16(ob.get("server_port")))
                else {
                    continue;
                };
                (srv, prt, json_str(ob.get("peer_public_key")))
            }
        } else {
            let (Some(srv), Some(prt)) =
                (json_str(ob.get("server")), json_u16(ob.get("server_port")))
            else {
                continue;
            };
            (srv, prt, None)
        };
        let tag = json_str(ob.get("tag"))
            .unwrap_or_else(|| format!("{}-{}", protocol.short_label(), server));
        let mut node = empty_node(tag, protocol, server, port);
        node.password_or_uuid = json_str(ob.get("password"))
            .or_else(|| json_str(ob.get("uuid")))
            .unwrap_or_default();
        node.method_or_flow = json_str(ob.get("method"))
            .or_else(|| json_str(ob.get("security")))
            .or_else(|| json_str(ob.get("flow")))
            .unwrap_or_default();
        node.detour = json_str(ob.get("detour"));
        node.plugin = json_str(ob.get("plugin")).map(|p| normalize_ss_plugin_name(&p));
        node.plugin_opts = json_str(ob.get("plugin_opts"));
        node.udp_over_tcp = json_bool(ob.get("udp_over_tcp")).unwrap_or(false)
            || ob.get("udp_over_tcp")
                .and_then(|v| json_bool(v.get("enabled")))
                .unwrap_or(false);
        node.hy2_up_mbps = ob.get("up_mbps").and_then(|v| v.as_u64()).map(|v| v as u32);
        node.hy2_down_mbps = ob.get("down_mbps").and_then(|v| v.as_u64()).map(|v| v as u32);
        node.tuic_congestion = json_str(ob.get("congestion_control"));
        if protocol == ProxyProtocol::Tuic {
            node.password_or_uuid = json_str(ob.get("uuid")).unwrap_or_default();
            node.method_or_flow = json_str(ob.get("password")).unwrap_or_default();
        } else if matches!(protocol, ProxyProtocol::Socks5 | ProxyProtocol::Http) {
            if let Some(u) = json_str(ob.get("username")) {
                node.method_or_flow = u;
            }
            if let Some(p) = json_str(ob.get("password")) {
                node.password_or_uuid = p;
            }
        } else if protocol == ProxyProtocol::Ssh {
            if let Some(u) = json_str(ob.get("user")).or_else(|| json_str(ob.get("username"))) {
                node.method_or_flow = u;
            }
            if let Some(p) = json_str(ob.get("password")) {
                node.password_or_uuid = p;
            }
            node.ssh_private_key = json_str(ob.get("private_key"));
        } else if protocol == ProxyProtocol::WireGuard {
            node.password_or_uuid = json_str(ob.get("private_key")).unwrap_or_default();
            node.wg_peer_public_key = peer_pubkey;
            node.wg_local_address = json_str(ob.get("local_address"))
                .or_else(|| {
                    ob.get("local_address")
                        .and_then(|v| v.as_array())
                        .and_then(|a| json_str(a.first()))
                })
                .or_else(|| json_str(ob.get("address")))
                .or_else(|| {
                    ob.get("address")
                        .and_then(|v| v.as_array())
                        .and_then(|a| json_str(a.first()))
                });
            node.wg_mtu = json_u16(ob.get("mtu"));
        }
        node.alter_id = ob
            .get("alter_id")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        if let Some(tls) = ob.get("tls") {
            node.tls = json_bool(tls.get("enabled")).unwrap_or(false);
            node.sni = json_str(tls.get("server_name"));
            node.skip_cert_verify = json_bool(tls.get("insecure")).unwrap_or(false);
            if let Some(arr) = tls.get("alpn").and_then(|v| v.as_array()) {
                node.alpn = arr.iter().filter_map(|x| json_str(Some(x))).collect();
            }
            if let Some(reality) = tls.get("reality") {
                if json_bool(reality.get("enabled")).unwrap_or(false) {
                    node.reality_public_key = json_str(reality.get("public_key"));
                    node.reality_short_id = json_str(reality.get("short_id"));
                }
            }
            if let Some(utls) = tls.get("utls") {
                if json_bool(utls.get("enabled")).unwrap_or(true) {
                    node.client_fingerprint = json_str(utls.get("fingerprint"));
                }
            }
        }
        if let Some(tr) = ob.get("transport") {
            if let Some(tt) = json_str(tr.get("type")) {
                node.network = Some(tt.to_ascii_lowercase());
                node.ws_path = json_str(tr.get("path"));
                node.ws_host = tr
                    .get("headers")
                    .and_then(|h| json_str(h.get("Host")).or_else(|| json_str(h.get("host"))))
                    .or_else(|| json_str(tr.get("host")));
                node.grpc_service_name = json_str(tr.get("service_name"));
                node.ws_max_early_data = tr
                    .get("max_early_data")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32);
                node.ws_early_data_header = json_str(tr.get("early_data_header_name"));
            }
        }
        if let Some(obfs) = ob.get("obfs") {
            node.obfs = json_str(obfs.get("type"));
            node.obfs_password = json_str(obfs.get("password"));
        }
        nodes.push(node);
    }
    Ok(nodes)
}

fn json_str(v: Option<&JsonValue>) -> Option<String> {
    match v? {
        JsonValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        JsonValue::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_u16(v: Option<&JsonValue>) -> Option<u16> {
    match v? {
        JsonValue::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        JsonValue::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn json_bool(v: Option<&JsonValue>) -> Option<bool> {
    match v? {
        JsonValue::Bool(b) => Some(*b),
        JsonValue::Number(n) => Some(n.as_u64().unwrap_or(0) != 0),
        JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

// =========================================================================
// 3. Forgiving Clash / Mihomo YAML Parser (with `proxies:` slice fallback)
// =========================================================================

/// Extracts remote HTTP/HTTPS URLs from a Clash / Mihomo `proxy-providers:` YAML section.
pub fn extract_clash_proxy_provider_urls(input: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    let collect = |doc: &YamlValue, urls: &mut Vec<String>, seen: &mut HashSet<String>| {
        let Some(map) = doc.get("proxy-providers").and_then(|v| v.as_mapping()) else {
            return;
        };
        for (_, entry) in map {
            let Some(em) = entry.as_mapping() else {
                continue;
            };
            let typ = yaml_str(map_get(em, "type"))
                .unwrap_or_else(|| "http".into())
                .to_ascii_lowercase();
            if typ != "http" && typ != "https" {
                continue;
            }
            if let Some(u) = yaml_str(map_get(em, "url")) {
                let ut = u.trim().to_string();
                if (ut.starts_with("http://") || ut.starts_with("https://"))
                    && seen.insert(ut.clone())
                {
                    urls.push(ut);
                }
            }
        }
    };
    if let Ok(doc) = serde_yaml::from_str::<YamlValue>(input) {
        collect(&doc, &mut urls, &mut seen);
    }
    if urls.is_empty() {
        if let Some(slice) = extract_yaml_section_block(input, "proxy-providers:") {
            if let Ok(doc) = serde_yaml::from_str::<YamlValue>(&slice) {
                collect(&doc, &mut urls, &mut seen);
            }
        }
    }
    urls
}

fn parse_clash_yaml_bundle(input: &str) -> ParsedSubscription {
    let proxy_provider_urls = extract_clash_proxy_provider_urls(input);
    if let Ok(mut doc) = serde_yaml::from_str::<YamlValue>(input) {
        let _ = doc.apply_merge();
        let nodes = extract_clash_nodes_from_yaml(&doc);
        if !nodes.is_empty() || !proxy_provider_urls.is_empty() {
            let groups = extract_clash_groups_from_yaml(&doc, &nodes);
            let rules = extract_clash_rules_from_yaml(&doc);
            let hosts = extract_clash_hosts_from_yaml(&doc);
            let fake_ip_excludes = extract_clash_fakeip_filter_from_yaml(&doc);
            return ParsedSubscription {
                nodes,
                groups,
                rules,
                proxy_provider_urls,
                hosts,
                fake_ip_excludes,
            };
        }
    }
    // Fallback: extract only the `proxies:` section (handles duplicate keys in `rules:` etc.).
    let nodes = extract_yaml_section_block(input, "proxies:")
        .and_then(|slice| serde_yaml::from_str::<YamlValue>(&slice).ok())
        .map(|doc| extract_clash_nodes_from_yaml(&doc))
        .unwrap_or_default();
    if !nodes.is_empty() || !proxy_provider_urls.is_empty() {
        let groups = extract_yaml_section_block(input, "proxy-groups:")
            .and_then(|g_slice| serde_yaml::from_str::<YamlValue>(&g_slice).ok())
            .map(|gdoc| extract_clash_groups_from_yaml(&gdoc, &nodes))
            .unwrap_or_default();
        let rules = extract_yaml_section_block(input, "rules:")
            .and_then(|r_slice| serde_yaml::from_str::<YamlValue>(&r_slice).ok())
            .map(|rdoc| extract_clash_rules_from_yaml(&rdoc))
            .unwrap_or_default();
        let hosts = extract_yaml_section_block(input, "hosts:")
            .and_then(|h_slice| serde_yaml::from_str::<YamlValue>(&h_slice).ok())
            .map(|hdoc| extract_clash_hosts_from_yaml(&hdoc))
            .unwrap_or_default();
        let fake_ip_excludes = extract_yaml_section_block(input, "dns:")
            .and_then(|d_slice| serde_yaml::from_str::<YamlValue>(&d_slice).ok())
            .map(|ddoc| extract_clash_fakeip_filter_from_yaml(&ddoc))
            .unwrap_or_default();
        return ParsedSubscription {
            nodes,
            groups,
            rules,
            proxy_provider_urls,
            hosts,
            fake_ip_excludes,
        };
    }
    ParsedSubscription::default()
}

fn normalize_ss_plugin_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "obfs" | "simple-obfs" | "obfs-local" => "obfs-local".to_string(),
        "v2ray-plugin" => "v2ray-plugin".to_string(),
        other => other.to_string(),
    }
}

fn parse_mbps_field(val: Option<&YamlValue>) -> Option<u32> {
    let v = val?;
    if let Some(n) = v.as_u64() {
        return (n > 0).then_some(n.min(10_000) as u32);
    }
    let s = yaml_str(Some(v))?;
    let digits: String = s
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok().filter(|&n| n > 0).map(|n| n.min(10_000))
}

fn extract_clash_hosts_from_yaml(doc: &YamlValue) -> Vec<HostEntry> {
    let Some(map) = doc.get("hosts").and_then(|v| v.as_mapping()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in map {
        let Some(domain) = yaml_str(Some(k)) else {
            continue;
        };
        let d = domain.trim().trim_start_matches("+.").trim_start_matches("*.").to_string();
        if d.is_empty() || d.contains('*') {
            continue;
        }
        let ip_candidate = yaml_str(Some(v)).or_else(|| {
            v.as_sequence()
                .and_then(|seq| seq.iter().find_map(|x| yaml_str(Some(x))))
        });
        let Some(ip_str) = ip_candidate else {
            continue;
        };
        if ip_str.trim().parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        out.push(HostEntry {
            id: format!("host-sub-{}", &Uuid::new_v4().to_string()[..8]),
            domain: d,
            ip: ip_str.trim().to_string(),
            enabled: true,
        });
    }
    out
}

fn extract_clash_fakeip_filter_from_yaml(doc: &YamlValue) -> Vec<String> {
    let Some(seq) = doc
        .get("dns")
        .and_then(|d| d.get("fake-ip-filter"))
        .and_then(|v| v.as_sequence())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in seq {
        let Some(raw) = yaml_str(Some(item)) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("geosite:") || trimmed.starts_with("rule-set:") {
            continue;
        }
        let cleaned = trimmed
            .trim_start_matches("+.")
            .trim_start_matches("*.")
            .trim_start_matches('.');
        if !cleaned.is_empty() && !cleaned.contains('*') && seen.insert(cleaned.to_ascii_lowercase()) {
            out.push(cleaned.to_string());
        }
    }
    out
}

fn parse_subscription_rule_line(line: &str, note: &str) -> Option<RouteRule> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let kind = match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" => RuleKind::Domain,
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
        "IP-CIDR" | "IP-CIDR6" => RuleKind::IpCidr,
        "DST-PORT" | "DEST-PORT" => RuleKind::Port,
        "PROCESS-NAME" => RuleKind::ProcessName,
        "RULE-SET" => RuleKind::RuleSet,
        "GEOSITE" => RuleKind::GeoSite,
        "GEOIP" => RuleKind::GeoIp,
        _ => return None,
    };
    let pattern = parts[1].trim();
    if pattern.is_empty() {
        return None;
    }
    // Skip trailing flags like `no-resolve`.
    let raw_target = parts[2].trim();
    if raw_target.is_empty() {
        return None;
    }
    let target_outbound = match raw_target.to_ascii_uppercase().as_str() {
        "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" | "REJECT-NO-DROP" | "BLOCK" => {
            "BLOCK".to_string()
        }
        "DIRECT" => "DIRECT".to_string(),
        "PROXY" => "Proxy".to_string(),
        _ => raw_target.to_string(),
    };
    Some(RouteRule {
        id: format!("rr-sub-{}", &Uuid::new_v4().to_string()[..8]),
        kind,
        pattern: pattern.to_string(),
        target_outbound,
        note: note.to_string(),
        enabled: true,
        source_id: None,
    })
}

fn extract_clash_rules_from_yaml(doc: &YamlValue) -> Vec<RouteRule> {
    let Some(list) = doc.get("rules").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|item| item.as_str())
        .filter_map(|line| parse_subscription_rule_line(line, "订阅规则"))
        .collect()
}

fn parse_surge_rules(input: &str) -> Vec<RouteRule> {
    let mut in_rule = false;
    let mut rules = Vec::new();
    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_rule = line.eq_ignore_ascii_case("[Rule]");
            continue;
        }
        if in_rule {
            if let Some(rr) = parse_subscription_rule_line(line, "Surge 规则") {
                rules.push(rr);
            }
        }
    }
    rules
}

fn extract_yaml_section_block(input: &str, section_key: &str) -> Option<String> {
    let mut lines = Vec::new();
    let mut inside = false;
    for raw in input.lines() {
        let trimmed = raw.trim();
        if !inside {
            if !raw.starts_with(' ') && !raw.starts_with('\t') && raw.trim_end() == section_key {
                inside = true;
                lines.push(section_key.to_string());
            } else if raw.starts_with(section_key) {
                inside = true;
                lines.push(raw.to_string());
            }
            continue;
        }
        // Stop at the next top-level YAML key (unindented non-comment, non-list line).
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !raw.starts_with(' ')
            && !raw.starts_with('\t')
            && !raw.starts_with('-')
        {
            break;
        }
        lines.push(raw.to_string());
    }
    if lines.len() > 1 {
        Some(lines.join("\n"))
    } else {
        None
    }
}

fn extract_clash_groups_from_yaml(doc: &YamlValue, nodes: &[ProxyNode]) -> Vec<PolicyGroup> {
    let Some(list) = doc.get("proxy-groups").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    let mut groups = Vec::new();
    for item in list {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let Some(name) = yaml_str(map_get(map, "name")) else {
            continue;
        };
        let gtype = yaml_str(map_get(map, "type"))
            .unwrap_or_else(|| "select".into())
            .to_ascii_lowercase();
        let kind = match gtype.as_str() {
            "url-test" | "urltest" => PolicyGroupKind::UrlTest,
            "fallback" | "load-balance" => PolicyGroupKind::Fallback,
            "select" => PolicyGroupKind::Select,
            _ => continue,
        };
        let test_url = yaml_str(map_get(map, "url"))
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
        let include_filter = yaml_str(map_get(map, "filter")).filter(|s| !s.trim().is_empty());
        let exclude_filter = yaml_str(map_get(map, "exclude-filter")).filter(|s| !s.trim().is_empty());
        let interval_secs = map_get(map, "interval")
            .and_then(|v| v.as_u64())
            .unwrap_or(180)
            .clamp(30, 86400);
        let tolerance_ms = map_get(map, "tolerance")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .unwrap_or(50);

        let mut members: Vec<String> = map_get(map, "proxies")
            .and_then(|v| v.as_sequence())
            .map(|seq| seq.iter().filter_map(|x| yaml_str(Some(x))).collect())
            .unwrap_or_default();

        let uses_provider = map_get(map, "use")
            .and_then(|v| v.as_sequence())
            .map(|seq| !seq.is_empty())
            .unwrap_or(false);
        let include_all = yaml_bool(map_get(map, "include-all")).unwrap_or(false)
            || yaml_bool(map_get(map, "include-all-proxies")).unwrap_or(false)
            || uses_provider;
        if include_all {
            let inc_re = include_filter.as_deref().and_then(|p| Regex::new(p).ok());
            let exc_re = exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
            for n in nodes {
                if let Some(ref re) = inc_re {
                    if !re.is_match(&n.tag) {
                        continue;
                    }
                }
                if let Some(ref re) = exc_re {
                    if re.is_match(&n.tag) {
                        continue;
                    }
                }
                if !members.contains(&n.tag) {
                    members.push(n.tag.clone());
                }
            }
        }

        if members.is_empty() && include_filter.is_none() && !uses_provider {
            continue;
        }
        let selected = members
            .first()
            .cloned()
            .unwrap_or_else(|| "DIRECT".into());
        groups.push(PolicyGroup {
            id: format!("grp-sub-{}", &Uuid::new_v4().to_string()[..8]),
            tag: name,
            kind,
            members,
            selected,
            test_url,
            include_filter: if include_all { include_filter } else { None },
            exclude_filter: if include_all { exclude_filter } else { None },
            interval_secs,
            tolerance_ms,
        });
    }
    groups
}

fn parse_surge_groups(input: &str) -> Vec<PolicyGroup> {
    let mut in_group = false;
    let mut groups = Vec::new();
    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_group = line.eq_ignore_ascii_case("[Proxy Group]");
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((name, spec)) = line.split_once('=') else {
            continue;
        };
        let parts: Vec<&str> = spec.split(',').map(|s| s.trim()).collect();
        if parts.len() < 2 {
            continue;
        }
        let kind = match parts[0].to_ascii_lowercase().as_str() {
            "select" => PolicyGroupKind::Select,
            "url-test" => PolicyGroupKind::UrlTest,
            "fallback" | "load-balance" => PolicyGroupKind::Fallback,
            _ => continue,
        };
        let mut members = Vec::new();
        let mut test_url = "https://www.gstatic.com/generate_204".to_string();
        let mut interval_secs = 180u64;
        let mut tolerance_ms = 50u32;
        for p in &parts[1..] {
            if let Some((k, v)) = p.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "url" => test_url = v.trim().to_string(),
                    "interval" => {
                        if let Ok(sec) = v.trim().parse::<u64>() {
                            interval_secs = sec.clamp(30, 86400);
                        }
                    }
                    "tolerance" => {
                        if let Ok(ms) = v.trim().parse::<u32>() {
                            tolerance_ms = ms;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if !p.is_empty() {
                members.push(p.to_string());
            }
        }
        if members.is_empty() {
            continue;
        }
        let selected = members[0].clone();
        groups.push(PolicyGroup {
            id: format!("grp-sub-{}", &Uuid::new_v4().to_string()[..8]),
            tag: name.trim().to_string(),
            kind,
            members,
            selected,
            test_url,
            include_filter: None,
            exclude_filter: None,
            interval_secs,
            tolerance_ms,
        });
    }
    groups
}

fn extract_clash_nodes_from_yaml(doc: &YamlValue) -> Vec<ProxyNode> {
    let Some(list) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    for item in list {
        if let Some(node) = parse_single_clash_proxy(item) {
            nodes.push(node);
        }
    }
    nodes
}

fn parse_single_clash_proxy(item: &YamlValue) -> Option<ProxyNode> {
    let map = item.as_mapping()?;
    let ptype = yaml_str(map_get(map, "type"))?.to_ascii_lowercase();
    let protocol = match ptype.as_str() {
        "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
        "trojan" => ProxyProtocol::Trojan,
        "vless" => ProxyProtocol::Vless,
        "vmess" => ProxyProtocol::Vmess,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "tuic" => ProxyProtocol::Tuic,
        "socks5" | "socks" => ProxyProtocol::Socks5,
        "http" => ProxyProtocol::Http,
        "wireguard" | "wg" => ProxyProtocol::WireGuard,
        "ssh" => ProxyProtocol::Ssh,
        _ => return None,
    };

    let server = yaml_str(map_get(map, "server"))?;
    let port = yaml_u16(map_get(map, "port")).filter(|&p| p > 0).or_else(|| {
        // Handle hysteria2 port-hopping `ports: "20000-40000"` by taking first valid port.
        let ports_s = yaml_str(map_get(map, "ports"))?;
        let first = ports_s.split([',', '-', '/']).next()?.trim();
        first.parse::<u16>().ok().filter(|&p| p > 0)
    })?;

    let tag = yaml_str(map_get(map, "name"))
        .unwrap_or_else(|| format!("{}-{}", protocol.short_label(), server));

    let mut node = empty_node(tag, protocol, server, port);
    node.password_or_uuid = yaml_str(map_get(map, "password"))
        .or_else(|| yaml_str(map_get(map, "uuid")))
        .unwrap_or_default();
    node.method_or_flow = yaml_str(map_get(map, "cipher"))
        .or_else(|| yaml_str(map_get(map, "flow")))
        .unwrap_or_default();
    if protocol == ProxyProtocol::Tuic {
        if let Some(uuid) = yaml_str(map_get(map, "uuid")) {
            node.password_or_uuid = uuid;
        }
        if let Some(pw) = yaml_str(map_get(map, "password")) {
            node.method_or_flow = pw;
        }
    } else if matches!(protocol, ProxyProtocol::Socks5 | ProxyProtocol::Http) {
        if let Some(u) = yaml_str(map_get(map, "username")) {
            node.method_or_flow = u;
        }
        if let Some(p) = yaml_str(map_get(map, "password")) {
            node.password_or_uuid = p;
        }
    } else if protocol == ProxyProtocol::WireGuard {
        node.password_or_uuid = yaml_str(map_get(map, "private-key"))
            .or_else(|| yaml_str(map_get(map, "private_key")))
            .unwrap_or_default();
        node.wg_peer_public_key = yaml_str(map_get(map, "public-key"))
            .or_else(|| yaml_str(map_get(map, "public_key")));
        node.wg_local_address = yaml_str(map_get(map, "ip"))
            .or_else(|| yaml_str(map_get(map, "address")));
        node.wg_mtu = yaml_u16(map_get(map, "mtu"));
        if let Some(pk) = node.wg_peer_public_key.clone() {
            node.method_or_flow = pk;
        }
    } else if protocol == ProxyProtocol::Ssh {
        node.method_or_flow = yaml_str(map_get(map, "username"))
            .or_else(|| yaml_str(map_get(map, "user")))
            .unwrap_or_else(|| "root".into());
        node.password_or_uuid = yaml_str(map_get(map, "password")).unwrap_or_default();
        node.ssh_private_key = yaml_str(map_get(map, "private-key"))
            .or_else(|| yaml_str(map_get(map, "private_key")));
    }
    node.alter_id = yaml_u16(map_get(map, "alterId")).unwrap_or(0);
    node.tls = yaml_bool(map_get(map, "tls")).unwrap_or(matches!(
        protocol,
        ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Tuic
    ));
    node.sni = yaml_str(map_get(map, "sni")).or_else(|| yaml_str(map_get(map, "servername")));
    node.skip_cert_verify = yaml_bool(map_get(map, "skip-cert-verify")).unwrap_or(false);
    node.udp = yaml_bool(map_get(map, "udp")).unwrap_or(true);
    node.obfs = yaml_str(map_get(map, "obfs"));
    node.obfs_password = yaml_str(map_get(map, "obfs-password"));
    node.client_fingerprint = yaml_str(map_get(map, "client-fingerprint"))
        .or_else(|| yaml_str(map_get(map, "fingerprint")));
    node.udp_over_tcp = yaml_bool(map_get(map, "udp-over-tcp")).unwrap_or(false)
        || yaml_bool(map_get(map, "udp_over_tcp")).unwrap_or(false);
    if protocol == ProxyProtocol::Hysteria2 {
        node.hy2_up_mbps = parse_mbps_field(map_get(map, "up"))
            .or_else(|| parse_mbps_field(map_get(map, "up_mbps")));
        node.hy2_down_mbps = parse_mbps_field(map_get(map, "down"))
            .or_else(|| parse_mbps_field(map_get(map, "down_mbps")));
    } else if protocol == ProxyProtocol::Tuic {
        node.tuic_congestion = yaml_str(map_get(map, "congestion-controller"))
            .or_else(|| yaml_str(map_get(map, "congestion_control")));
    }
    if protocol == ProxyProtocol::Shadowsocks {
        if let Some(plugin_raw) = yaml_str(map_get(map, "plugin")) {
            let norm_p = normalize_ss_plugin_name(&plugin_raw);
            let mut opts_parts = Vec::new();
            if let Some(po) = map_get(map, "plugin-opts").and_then(|v| v.as_mapping()) {
                if norm_p == "obfs-local" {
                    if let Some(mode) = yaml_str(map_get(po, "mode")) {
                        opts_parts.push(format!("obfs={}", mode));
                    }
                    if let Some(host) = yaml_str(map_get(po, "host")) {
                        opts_parts.push(format!("obfs-host={}", host));
                    }
                } else if norm_p == "v2ray-plugin" {
                    if let Some(mode) = yaml_str(map_get(po, "mode")) {
                        opts_parts.push(format!("mode={}", mode));
                    }
                    if yaml_bool(map_get(po, "tls")).unwrap_or(false) {
                        opts_parts.push("tls".into());
                    }
                    if let Some(host) = yaml_str(map_get(po, "host")) {
                        opts_parts.push(format!("host={}", host));
                    }
                    if let Some(path) = yaml_str(map_get(po, "path")) {
                        opts_parts.push(format!("path={}", path));
                    }
                    if !yaml_bool(map_get(po, "mux")).unwrap_or(true) {
                        opts_parts.push("mux=0".into());
                    }
                }
            } else if let Some(po_str) = yaml_str(map_get(map, "plugin-opts")) {
                opts_parts.push(po_str);
            }
            node.plugin = Some(norm_p);
            if !opts_parts.is_empty() {
                node.plugin_opts = Some(opts_parts.join(";"));
            }
        } else if let Some(obfs_mode) = yaml_str(map_get(map, "obfs")) {
            // Legacy Clash SS top-level `obfs` + `obfs-host` syntax
            let mut opts_parts = vec![format!("obfs={}", obfs_mode)];
            if let Some(host) = yaml_str(map_get(map, "obfs-host")) {
                opts_parts.push(format!("obfs-host={}", host));
            }
            node.plugin = Some("obfs-local".into());
            node.plugin_opts = Some(opts_parts.join(";"));
        }
    }
    node.detour = yaml_str(map_get(map, "dialer-proxy"))
        .or_else(|| yaml_str(map_get(map, "detour")))
        .filter(|s| !s.trim().is_empty());

    if let Some(alpn_val) = map_get(map, "alpn") {
        if let Some(seq) = alpn_val.as_sequence() {
            node.alpn = seq.iter().filter_map(|x| yaml_str(Some(x))).collect();
        } else if let Some(s) = yaml_str(Some(alpn_val)) {
            node.alpn = s
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
        }
    }

    if let Some(reality) = map_get(map, "reality-opts").and_then(|v| v.as_mapping()) {
        node.reality_public_key = yaml_str(map_get(reality, "public-key"));
        node.reality_short_id = yaml_str(map_get(reality, "short-id"));
        if node.reality_public_key.is_some() {
            node.tls = true;
        }
    }

    if let Some(net) = yaml_str(map_get(map, "network")) {
        node.network = Some(net.to_ascii_lowercase());
    }
    if let Some(ws_opts) = map_get(map, "ws-opts").and_then(|v| v.as_mapping()) {
        node.network = Some("ws".into());
        node.ws_path = yaml_str(map_get(ws_opts, "path"));
        if let Some(hdrs) = map_get(ws_opts, "headers").and_then(|v| v.as_mapping()) {
            node.ws_host =
                yaml_str(map_get(hdrs, "Host")).or_else(|| yaml_str(map_get(hdrs, "host")));
        }
        node.ws_max_early_data = map_get(ws_opts, "max-early-data")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        node.ws_early_data_header = yaml_str(map_get(ws_opts, "early-data-header-name"));
    } else if let Some(ws_path) = yaml_str(map_get(map, "ws-path")) {
        node.network = Some("ws".into());
        node.ws_path = Some(ws_path);
        if let Some(hdrs) = map_get(map, "ws-headers").and_then(|v| v.as_mapping()) {
            node.ws_host =
                yaml_str(map_get(hdrs, "Host")).or_else(|| yaml_str(map_get(hdrs, "host")));
        }
    }
    if let Some(grpc) = map_get(map, "grpc-opts").and_then(|v| v.as_mapping()) {
        node.network = Some("grpc".into());
        node.grpc_service_name = yaml_str(map_get(grpc, "grpc-service-name"));
    }
    if let Some(h2_opts) = map_get(map, "h2-opts").and_then(|v| v.as_mapping()) {
        node.network = Some("h2".into());
        node.ws_path = yaml_str(map_get(h2_opts, "path"));
        if let Some(hosts) = map_get(h2_opts, "host").and_then(|v| v.as_sequence()) {
            node.ws_host = hosts.iter().find_map(|x| yaml_str(Some(x)));
        }
    }
    if let Some(hu_opts) = map_get(map, "httpupgrade-opts").and_then(|v| v.as_mapping()) {
        node.network = Some("httpupgrade".into());
        node.ws_path = yaml_str(map_get(hu_opts, "path"));
        node.ws_host = yaml_str(map_get(hu_opts, "host")).or_else(|| {
            map_get(hu_opts, "headers")
                .and_then(|v| v.as_mapping())
                .and_then(|h| yaml_str(map_get(h, "Host")).or_else(|| yaml_str(map_get(h, "host"))))
        });
    }

    Some(node)
}

fn map_get<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a YamlValue> {
    map.get(YamlValue::String(key.to_string()))
}

fn yaml_str(v: Option<&YamlValue>) -> Option<String> {
    match v? {
        YamlValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_u16(v: Option<&YamlValue>) -> Option<u16> {
    match v? {
        YamlValue::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        YamlValue::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn yaml_bool(v: Option<&YamlValue>) -> Option<bool> {
    match v? {
        YamlValue::Bool(b) => Some(*b),
        YamlValue::Number(n) => Some(n.as_u64().unwrap_or(0) != 0),
        YamlValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

// =========================================================================
// 4. Plain URI List Parser (SS / VMess / VLESS / Trojan / HY2 / TUIC / SOCKS / HTTP)
// =========================================================================

fn parse_uri_lines(input: &str) -> Vec<ProxyNode> {
    let mut nodes = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(node) = parse_single_uri(line) {
            nodes.push(node);
        }
    }
    nodes
}

fn parse_single_uri(raw: &str) -> Option<ProxyNode> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("ss://") {
        return parse_ss_uri(raw);
    }
    if lower.starts_with("vmess://") {
        return parse_vmess_uri(raw);
    }
    let url = Url::parse(raw).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "trojan" => ProxyProtocol::Trojan,
        "vless" => ProxyProtocol::Vless,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "tuic" => ProxyProtocol::Tuic,
        "socks5" | "socks" => ProxyProtocol::Socks5,
        "http" | "https" => ProxyProtocol::Http,
        "wireguard" | "wg" => ProxyProtocol::WireGuard,
        "ssh" => ProxyProtocol::Ssh,
        _ => return None,
    };

    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(match protocol {
        ProxyProtocol::Socks5 => 1080,
        ProxyProtocol::WireGuard => 2408,
        ProxyProtocol::Ssh => 22,
        ProxyProtocol::Http => {
            if scheme == "https" {
                443
            } else {
                80
            }
        }
        _ => 443,
    });
    let tag = url
        .fragment()
        .map(percent_decode_lossy)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}-{}", protocol.short_label(), server));

    let mut node = empty_node(tag, protocol, server, port);
    node.password_or_uuid = if matches!(protocol, ProxyProtocol::Hysteria2 | ProxyProtocol::Trojan) {
        match url.password() {
            Some(pw) if !pw.is_empty() => format!("{}:{}", percent_decode_lossy(url.username()), percent_decode_lossy(pw)),
            _ => percent_decode_lossy(url.username()),
        }
    } else {
        percent_decode_lossy(url.username())
    };
    if protocol == ProxyProtocol::Tuic {
        if let Some(pw) = url.password() {
            node.method_or_flow = percent_decode_lossy(pw);
        }
    } else if matches!(protocol, ProxyProtocol::Socks5 | ProxyProtocol::Http) {
        if !url.username().is_empty() {
            node.method_or_flow = percent_decode_lossy(url.username());
            node.password_or_uuid = url.password().map(percent_decode_lossy).unwrap_or_default();
        } else {
            node.password_or_uuid.clear();
        }
    } else if protocol == ProxyProtocol::Ssh {
        node.method_or_flow = if url.username().is_empty() {
            "root".into()
        } else {
            percent_decode_lossy(url.username())
        };
        node.password_or_uuid = url.password().map(percent_decode_lossy).unwrap_or_default();
    }

    let mut security = String::new();
    for (k, v) in url.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "sni" | "peer" => {
                if !v.trim().is_empty() {
                    node.sni = Some(v.trim().to_string());
                }
            }
            "flow" => node.method_or_flow = v.to_string(),
            "security" => security = v.to_ascii_lowercase(),
            "pbk" => node.reality_public_key = (!v.is_empty()).then(|| v.to_string()),
            "sid" => node.reality_short_id = (!v.is_empty()).then(|| v.to_string()),
            "type" => {
                let t = v.to_ascii_lowercase();
                if matches!(t.as_str(), "ws" | "grpc" | "http" | "h2" | "httpupgrade") {
                    node.network = Some(t);
                }
            }
            "path" => node.ws_path = (!v.is_empty()).then(|| v.to_string()),
            "host" => node.ws_host = (!v.is_empty()).then(|| v.to_string()),
            "servicename" | "service_name" => {
                node.grpc_service_name = (!v.is_empty()).then(|| v.to_string());
            }
            "alpn" => {
                node.alpn = v
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
            }
            "publickey" | "public_key" | "peer_pk" => {
                if !v.trim().is_empty() {
                    node.wg_peer_public_key = Some(v.trim().to_string());
                    if protocol == ProxyProtocol::WireGuard {
                        node.method_or_flow = v.trim().to_string();
                    }
                }
            }
            "address" | "ip" => {
                if protocol == ProxyProtocol::WireGuard && !v.trim().is_empty() {
                    node.wg_local_address = Some(v.trim().to_string());
                }
            }
            "mtu" => {
                if protocol == ProxyProtocol::WireGuard {
                    node.wg_mtu = v.trim().parse::<u16>().ok();
                }
            }
            "insecure" | "allowinsecure" | "allow_insecure" => {
                node.skip_cert_verify = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
            }
            "obfs" => {
                let ov = v.trim();
                node.obfs = (!ov.is_empty() && !ov.eq_ignore_ascii_case("none")).then(|| ov.to_string());
            }
            "obfs-password" => node.obfs_password = (!v.is_empty()).then(|| v.to_string()),
            "fp" => {
                if !v.trim().is_empty() {
                    node.client_fingerprint = Some(v.trim().to_string());
                }
            }
            "ed" => {
                node.ws_max_early_data = v.trim().parse::<u32>().ok().filter(|&n| n > 0);
            }
            "congestion_control" | "cc" => {
                if protocol == ProxyProtocol::Tuic && !v.trim().is_empty() {
                    node.tuic_congestion = Some(v.trim().to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }

    node.tls = matches!(
        protocol,
        ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Tuic
    ) || scheme == "https"
        || matches!(security.as_str(), "tls" | "reality")
        || node.reality_public_key.is_some();

    Some(node)
}

fn parse_vmess_uri(raw: &str) -> Option<ProxyNode> {
    let body = raw[8..].split('#').next().unwrap_or(&raw[8..]).trim();
    let decoded = decode_base64_flexible(body)?;
    let val: JsonValue = serde_json::from_str(&decoded).ok()?;
    let server = json_str(val.get("add"))?;
    let port = json_u16(val.get("port"))?;
    let uuid = json_str(val.get("id"))?;
    let tag = json_str(val.get("ps")).unwrap_or_else(|| format!("VMess-{}", server));
    let mut node = empty_node(tag, ProxyProtocol::Vmess, server, port);
    node.password_or_uuid = uuid;
    node.method_or_flow = json_str(val.get("scy")).unwrap_or_else(|| "auto".into());
    node.alter_id = json_u16(val.get("aid")).unwrap_or(0);
    let tls_str = json_str(val.get("tls")).unwrap_or_default().to_ascii_lowercase();
    node.tls = tls_str == "tls" || tls_str == "true" || tls_str == "1";
    node.sni = json_str(val.get("sni"));
    node.skip_cert_verify = json_bool(val.get("allowInsecure")).unwrap_or(false);
    if let Some(alpn) = json_str(val.get("alpn")) {
        node.alpn = alpn
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(net) = json_str(val.get("net")) {
        let nl = net.to_ascii_lowercase();
        if nl == "ws" {
            node.network = Some("ws".into());
            node.ws_path = json_str(val.get("path"));
            node.ws_host = json_str(val.get("host"));
        } else if nl == "grpc" {
            node.network = Some("grpc".into());
            node.grpc_service_name = json_str(val.get("path"));
        } else if matches!(nl.as_str(), "h2" | "http" | "httpupgrade") {
            node.network = Some(nl);
            node.ws_path = json_str(val.get("path"));
            node.ws_host = json_str(val.get("host"));
        }
    }
    Some(node)
}

fn parse_ss_uri(raw: &str) -> Option<ProxyNode> {
    let rest = &raw[5..];
    let (body_and_query, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };
    let (body_raw, query_opt) = match body_and_query.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (body_and_query, None),
    };
    let body = body_raw.trim_end_matches('/');

    let (method, password, server, port) = if let Some((userinfo, hostport)) = body.rsplit_once('@') {
        let decoded = if userinfo.contains(':') {
            percent_decode_lossy(userinfo)
        } else {
            decode_base64_flexible(userinfo).unwrap_or_else(|| percent_decode_lossy(userinfo))
        };
        let (method, password) = decoded.split_once(':')?;
        let (server, port) = parse_host_port(hostport)?;
        (method.to_string(), password.to_string(), server, port)
    } else {
        let decoded = decode_base64_flexible(body)?;
        let (cred, hostport) = decoded.rsplit_once('@')?;
        let (method, password) = cred.split_once(':')?;
        let (server, port) = parse_host_port(hostport)?;
        (method.to_string(), password.to_string(), server, port)
    };

    let tag = fragment
        .map(percent_decode_lossy)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SS-{}", server));

    let mut node = empty_node(tag, ProxyProtocol::Shadowsocks, server, port);
    node.password_or_uuid = password;
    node.method_or_flow = method;
    node.udp = true;
    if let Some(qs) = query_opt {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("plugin") {
                    let decoded = percent_decode_lossy(v);
                    let mut parts = decoded.splitn(2, ';');
                    if let Some(name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                        node.plugin = Some(normalize_ss_plugin_name(name));
                        if let Some(opts) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                            node.plugin_opts = Some(opts.to_string());
                        }
                    }
                }
            }
        }
    }
    Some(node)
}

fn parse_host_port(input: &str) -> Option<(String, u16)> {
    let clean = input.trim().trim_end_matches('/');
    if let Some(rest) = clean.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((ipv6.to_string(), port));
    }
    let (server, port_str) = clean.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((server.to_string(), port))
}

fn decode_base64_flexible(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 4 {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

/// Strict RFC 3986 `%XX` percent-decoder (preserves literal `+` and `&` in passwords,
/// WireGuard base64 keys, and node tags).
fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_uri(input: &str) -> String {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{:02X}", b)
            }
        })
        .collect()
}

/// Formats a `ProxyNode` back into a shareable standard URI (`ss://`, `trojan://`, `vless://`,
/// `vmess://`, `hysteria2://`, `tuic://`, `socks5://`, `http://`).
pub fn format_node_uri(node: &ProxyNode) -> String {
    let tag_enc = percent_encode_uri(&node.tag);
    let host = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]", node.server)
    } else {
        node.server.clone()
    };
    match node.protocol {
        ProxyProtocol::Direct => "direct://".into(),
        ProxyProtocol::Block => "reject://".into(),
        ProxyProtocol::Shadowsocks => {
            let method = if node.method_or_flow.is_empty() {
                "aes-256-gcm"
            } else {
                node.method_or_flow.as_str()
            };
            let cred = URL_SAFE_NO_PAD.encode(format!("{}:{}", method, node.password_or_uuid));
            format!("ss://{}@{}:{}#{}", cred, host, node.port, tag_enc)
        }
        ProxyProtocol::Trojan => {
            let mut params = Vec::new();
            if let Some(ref sni) = node.sni {
                params.push(format!("sni={}", percent_encode_uri(sni)));
            }
            if node.skip_cert_verify {
                params.push("allowInsecure=1".into());
            }
            if let Some(ref net) = node.network {
                params.push(format!("type={}", net));
            }
            if let Some(ref p) = node.ws_path {
                params.push(format!("path={}", percent_encode_uri(p)));
            }
            if let Some(ref h) = node.ws_host {
                params.push(format!("host={}", percent_encode_uri(h)));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "trojan://{}@{}:{}{}#{}",
                percent_encode_uri(&node.password_or_uuid),
                host,
                node.port,
                qs,
                tag_enc
            )
        }
        ProxyProtocol::Vless => {
            let mut params = Vec::new();
            if node.reality_public_key.is_some() {
                params.push("security=reality".into());
            } else if node.tls {
                params.push("security=tls".into());
            }
            if !node.method_or_flow.is_empty() {
                params.push(format!("flow={}", percent_encode_uri(&node.method_or_flow)));
            }
            if let Some(ref sni) = node.sni {
                params.push(format!("sni={}", percent_encode_uri(sni)));
            }
            if let Some(ref pbk) = node.reality_public_key {
                params.push(format!("pbk={}", percent_encode_uri(pbk)));
            }
            if let Some(ref sid) = node.reality_short_id {
                params.push(format!("sid={}", percent_encode_uri(sid)));
            }
            if let Some(ref net) = node.network {
                params.push(format!("type={}", net));
            }
            if let Some(ref p) = node.ws_path {
                params.push(format!("path={}", percent_encode_uri(p)));
            }
            if let Some(ref h) = node.ws_host {
                params.push(format!("host={}", percent_encode_uri(h)));
            }
            if let Some(ref g) = node.grpc_service_name {
                params.push(format!("serviceName={}", percent_encode_uri(g)));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "vless://{}@{}:{}{}#{}",
                percent_encode_uri(&node.password_or_uuid),
                host,
                node.port,
                qs,
                tag_enc
            )
        }
        ProxyProtocol::Vmess => {
            let obj = serde_json::json!({
                "v": "2",
                "ps": node.tag,
                "add": node.server,
                "port": node.port.to_string(),
                "id": node.password_or_uuid,
                "aid": node.alter_id.to_string(),
                "scy": if node.method_or_flow.is_empty() { "auto" } else { node.method_or_flow.as_str() },
                "net": node.network.as_deref().unwrap_or("tcp"),
                "host": node.ws_host.as_deref().unwrap_or(""),
                "path": node.ws_path.as_deref().or(node.grpc_service_name.as_deref()).unwrap_or(""),
                "tls": if node.tls { "tls" } else { "" },
                "sni": node.sni.as_deref().unwrap_or(""),
                "allowInsecure": if node.skip_cert_verify { "1" } else { "0" },
            });
            format!("vmess://{}", STANDARD_NO_PAD.encode(obj.to_string()))
        }
        ProxyProtocol::Hysteria2 => {
            let mut params = Vec::new();
            if let Some(ref sni) = node.sni {
                params.push(format!("sni={}", percent_encode_uri(sni)));
            }
            if node.skip_cert_verify {
                params.push("insecure=1".into());
            }
            if let Some(ref obfs) = node.obfs {
                params.push(format!("obfs={}", percent_encode_uri(obfs)));
            }
            if let Some(ref opw) = node.obfs_password {
                params.push(format!("obfs-password={}", percent_encode_uri(opw)));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "hysteria2://{}@{}:{}{}#{}",
                percent_encode_uri(&node.password_or_uuid),
                host,
                node.port,
                qs,
                tag_enc
            )
        }
        ProxyProtocol::Tuic => {
            let mut params = Vec::new();
            if let Some(ref sni) = node.sni {
                params.push(format!("sni={}", percent_encode_uri(sni)));
            }
            if !node.alpn.is_empty() {
                params.push(format!("alpn={}", node.alpn.join(",")));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "tuic://{}:{}@{}:{}{}#{}",
                percent_encode_uri(&node.password_or_uuid),
                percent_encode_uri(&node.method_or_flow),
                host,
                node.port,
                qs,
                tag_enc
            )
        }
        ProxyProtocol::Socks5 | ProxyProtocol::Http => {
            let scheme = if node.protocol == ProxyProtocol::Socks5 {
                "socks5"
            } else if node.tls {
                "https"
            } else {
                "http"
            };
            let auth = if !node.method_or_flow.is_empty() {
                if !node.password_or_uuid.is_empty() {
                    format!(
                        "{}:{}@",
                        percent_encode_uri(&node.method_or_flow),
                        percent_encode_uri(&node.password_or_uuid)
                    )
                } else {
                    format!("{}@", percent_encode_uri(&node.method_or_flow))
                }
            } else {
                String::new()
            };
            format!("{}://{}{}:{}#{}", scheme, auth, host, node.port, tag_enc)
        }
        ProxyProtocol::WireGuard => {
            let mut params = Vec::new();
            if let Some(ref pk) = node.wg_peer_public_key {
                params.push(format!("publickey={}", percent_encode_uri(pk)));
            }
            if let Some(ref addr) = node.wg_local_address {
                params.push(format!("address={}", percent_encode_uri(addr)));
            }
            if let Some(mtu) = node.wg_mtu {
                params.push(format!("mtu={}", mtu));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "wireguard://{}@{}:{}{}#{}",
                percent_encode_uri(&node.password_or_uuid),
                host,
                node.port,
                qs,
                tag_enc
            )
        }
        ProxyProtocol::Ssh => {
            let user = if node.method_or_flow.is_empty() {
                "root"
            } else {
                node.method_or_flow.as_str()
            };
            let auth = if !node.password_or_uuid.is_empty() {
                format!(
                    "{}:{}",
                    percent_encode_uri(user),
                    percent_encode_uri(&node.password_or_uuid)
                )
            } else {
                percent_encode_uri(user)
            };
            format!("ssh://{}@{}:{}#{}", auth, host, node.port, tag_enc)
        }
    }
}

/// Exports the active `AppConfig` as a clean Surge-compatible `.conf` profile
/// (`[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`).
pub fn export_surge_conf(config: &AppConfig) -> String {
    let mut out = String::new();
    out.push_str("[General]\n");
    out.push_str(&format!(
        "dns-server = {}, {}\n",
        config.dns.local_dns, config.dns.fallback_dns
    ));
    out.push_str(&format!("allow-wifi-access = {}\n", config.allow_lan));
    out.push_str(&format!("http-listen = 127.0.0.1:{}\n", config.mixed_port));
    out.push_str(&format!("socks5-listen = 127.0.0.1:{}\n", config.mixed_port));
    if !config.system_proxy_bypass.is_empty() {
        out.push_str(&format!(
            "skip-proxy = {}\n",
            config.system_proxy_bypass.join(", ")
        ));
    }
    out.push_str(&format!("internet-test-url = {}\n", config.url_test_url));

    out.push_str("\n[Proxy]\n");
    for n in &config.nodes {
        let up_tail = n
            .detour
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|d| format!(", underlying-proxy={}", d.trim()))
            .unwrap_or_default();
        match n.protocol {
            ProxyProtocol::Direct => out.push_str("DIRECT = direct\n"),
            ProxyProtocol::Block => out.push_str("REJECT = reject\n"),
            ProxyProtocol::Shadowsocks => {
                let method = if n.method_or_flow.is_empty() {
                    "aes-256-gcm"
                } else {
                    n.method_or_flow.as_str()
                };
                out.push_str(&format!(
                    "{} = ss, {}, {}, encrypt-method={}, password={}, udp-relay={}{}\n",
                    n.tag, n.server, n.port, method, n.password_or_uuid, n.udp, up_tail
                ));
            }
            ProxyProtocol::Trojan => {
                let mut extra = Vec::new();
                if let Some(ref sni) = n.sni {
                    extra.push(format!("sni={}", sni));
                }
                if n.skip_cert_verify {
                    extra.push("skip-cert-verify=true".into());
                }
                if n.network.as_deref() == Some("ws") {
                    extra.push("ws=true".into());
                    if let Some(ref p) = n.ws_path {
                        extra.push(format!("ws-path={}", p));
                    }
                    if let Some(ref h) = n.ws_host {
                        extra.push(format!("ws-headers=Host:{}", h));
                    }
                }
                let tail = if extra.is_empty() {
                    String::new()
                } else {
                    format!(", {}", extra.join(", "))
                };
                out.push_str(&format!(
                    "{} = trojan, {}, {}, password={}{}{}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, tail, up_tail
                ));
            }
            ProxyProtocol::Hysteria2 => {
                let mut extra = Vec::new();
                if let Some(ref sni) = n.sni {
                    extra.push(format!("sni={}", sni));
                }
                if n.skip_cert_verify {
                    extra.push("skip-cert-verify=true".into());
                }
                let tail = if extra.is_empty() {
                    String::new()
                } else {
                    format!(", {}", extra.join(", "))
                };
                out.push_str(&format!(
                    "{} = hysteria2, {}, {}, password={}{}{}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, tail, up_tail
                ));
            }
            ProxyProtocol::Vmess => {
                out.push_str(&format!(
                    "{} = vmess, {}, {}, username={}, tls={}, skip-cert-verify={}{}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, n.tls, n.skip_cert_verify, up_tail
                ));
            }
            ProxyProtocol::Vless => {
                out.push_str(&format!(
                    "{} = vless, {}, {}, uuid={}, tls={}{}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, n.tls, up_tail
                ));
            }
            ProxyProtocol::Tuic => {
                out.push_str(&format!(
                    "{} = tuic, {}, {}, uuid={}, password={}{}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, n.method_or_flow, up_tail
                ));
            }
            ProxyProtocol::Socks5 => {
                let auth = if !n.method_or_flow.is_empty() {
                    format!(", username={}, password={}", n.method_or_flow, n.password_or_uuid)
                } else {
                    String::new()
                };
                let kind = if n.tls { "socks5-tls" } else { "socks5" };
                out.push_str(&format!(
                    "{} = {}, {}, {}{}{}\n",
                    n.tag, kind, n.server, n.port, auth, up_tail
                ));
            }
            ProxyProtocol::Http => {
                let auth = if !n.method_or_flow.is_empty() {
                    format!(", username={}, password={}", n.method_or_flow, n.password_or_uuid)
                } else {
                    String::new()
                };
                let kind = if n.tls { "https" } else { "http" };
                out.push_str(&format!(
                    "{} = {}, {}, {}{}{}\n",
                    n.tag, kind, n.server, n.port, auth, up_tail
                ));
            }
            ProxyProtocol::WireGuard => {
                let pk = n.wg_peer_public_key.as_deref().unwrap_or("");
                let addr = n.wg_local_address.as_deref().unwrap_or("172.16.0.2/32");
                out.push_str(&format!(
                    "{} = wireguard, {}, {}, private-key={}, public-key={}, self-ip={}\n",
                    n.tag, n.server, n.port, n.password_or_uuid, pk, addr
                ));
            }
            ProxyProtocol::Ssh => {
                let user = if n.method_or_flow.is_empty() {
                    "root"
                } else {
                    n.method_or_flow.as_str()
                };
                out.push_str(&format!(
                    "{} = ssh, {}, {}, username={}, password={}\n",
                    n.tag, n.server, n.port, user, n.password_or_uuid
                ));
            }
        }
    }

    out.push_str("\n[Proxy Group]\n");
    for g in &config.policy_groups {
        let gtype = match g.kind {
            PolicyGroupKind::Select => "select",
            PolicyGroupKind::UrlTest => "url-test",
            PolicyGroupKind::Fallback => "fallback",
        };
        let members: Vec<String> = g
            .members
            .iter()
            .map(|m| if m == "BLOCK" { "REJECT".into() } else { m.clone() })
            .collect();
        if matches!(g.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback) {
            out.push_str(&format!(
                "{} = {}, {}, url={}, interval=300\n",
                g.tag,
                gtype,
                members.join(", "),
                g.test_url
            ));
        } else {
            out.push_str(&format!("{} = {}, {}\n", g.tag, gtype, members.join(", ")));
        }
    }

    out.push_str("\n[Rule]\n");
    for r in config.route_rules.iter().filter(|r| r.enabled) {
        let kind = match r.kind {
            RuleKind::Domain => "DOMAIN",
            RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
            RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
            RuleKind::IpCidr => "IP-CIDR",
            RuleKind::Port => "DEST-PORT",
            RuleKind::ProcessName => "PROCESS-NAME",
            RuleKind::RuleSet => "RULE-SET",
            RuleKind::GeoSite => "GEOSITE",
            RuleKind::GeoIp => "GEOIP",
        };
        let target = if r.target_outbound == "BLOCK" {
            "REJECT"
        } else {
            r.target_outbound.as_str()
        };
        out.push_str(&format!("{},{},{}\n", kind, r.pattern, target));
    }
    let final_target = if config.default_outbound == "BLOCK" {
        "REJECT"
    } else {
        config.default_outbound.as_str()
    };
    out.push_str(&format!("FINAL,{}\n", final_target));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppConfig;
    use crate::singbox::SingBoxCompiler;

    #[test]
    fn normalizes_deep_links_and_quotes() {
        let wrapped = r#"  "https://example.com/sub?token=abc"  "#;
        assert_eq!(
            normalize_subscription_input(wrapped),
            "https://example.com/sub?token=abc"
        );
        let clash_link =
            "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%2Fv1%3Ftok%3D123";
        assert_eq!(
            normalize_subscription_input(clash_link),
            "https://sub.example.com/api/v1?tok=123"
        );
        let sb_link =
            "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example.com%2Fsb.json#MySub";
        assert_eq!(
            normalize_subscription_input(sb_link),
            "https://sub.example.com/sb.json"
        );
        let sub_b64 = format!("sub://{}", URL_SAFE_NO_PAD.encode("https://sub.example.com/list"));
        assert_eq!(
            normalize_subscription_input(&sub_b64),
            "https://sub.example.com/list"
        );
    }

    #[test]
    fn parses_clash_yaml_proxies_forgivingly_with_transports_and_dirty_fields() {
        let yaml = format!(
            "\u{feff}{}",
            r#"proxies:
  - name: "JP-Game"
    type: hysteria2
    server: jp.example.com
    ports: "20000-20010"
    password: 123456
    sni: jp.example.com
    obfs: salamander
    obfs-password: secret
    skip-cert-verify: "true"
    udp: true
  - name: "SG-VLESS"
    type: vless
    server: sg.example.com
    port: "443"
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.cloudflare.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: pub123
      short-id: 1234
  - name: "US-VMess-WS"
    type: vmess
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ws-path
      headers:
        Host: cdn.example.com
  - name: "Unsupported-Type"
    type: unknown-proto
    server: unk.example.com
    port: 51820
"#
        );
        let nodes = parse_subscription(&yaml).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].tag, "JP-Game");
        assert_eq!(nodes[0].port, 20000);
        assert_eq!(nodes[0].password_or_uuid, "123456");
        assert_eq!(nodes[0].obfs.as_deref(), Some("salamander"));
        assert!(nodes[0].skip_cert_verify);
        assert_eq!(nodes[1].port, 443);
        assert_eq!(nodes[1].reality_short_id.as_deref(), Some("1234"));
        assert_eq!(nodes[2].network.as_deref(), Some("ws"));
        assert_eq!(nodes[2].ws_path.as_deref(), Some("/ws-path"));
        assert_eq!(nodes[2].ws_host.as_deref(), Some("cdn.example.com"));
    }

    #[test]
    fn parses_base64_clash_yaml_and_singbox_json() {
        let yaml = "proxies:\n  - {name: 'HK-1', type: trojan, server: hk.example.com, port: 443, password: pw}\n  - {name: 'HK-1', type: ss, server: hk2.example.com, port: 8388, cipher: aes-256-gcm, password: pw}\n";
        let b64 = STANDARD.encode(yaml);
        let nodes = parse_subscription(&b64).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "HK-1");
        assert_eq!(nodes[1].tag, "HK-1 #2");

        let sb_json = r#"{
            "outbounds": [
                {"type": "vless", "tag": "SB-VLESS", "server": "sb.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": true, "server_name": "sb.example.com", "insecure": true, "alpn": ["h2"]}, "transport": {"type": "grpc", "service_name": "mygrpc"}}
            ]
        }"#;
        let sb_nodes = parse_subscription(sb_json).unwrap();
        assert_eq!(sb_nodes.len(), 1);
        assert_eq!(sb_nodes[0].grpc_service_name.as_deref(), Some("mygrpc"));
        assert_eq!(sb_nodes[0].alpn, vec!["h2"]);
    }

    #[test]
    fn parses_uri_lines_including_vmess_ss_plugin_ipv6_and_validates_singbox() {
        let vmess_json = r#"{"v":"2","ps":"HK-VMess-WS","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"ws.example.com","path":"/v2","tls":"tls","sni":"ws.example.com","allowInsecure":"1"}"#;
        let vmess_uri = format!("vmess://{}", STANDARD_NO_PAD.encode(vmess_json));
        let ss_user = STANDARD_NO_PAD.encode("aes-256-gcm:mypassword");
        let input = format!(
            "{vmess_uri}\n\
             ss://{ss_user}@[2001:db8::1]:8388/?plugin=obfs-local#HK-SS-V6\n\
             trojan://trpass@tr.example.com:443?sni=tr.example.com&allowInsecure=1&type=ws&path=/tr#US-Trojan\n\
             vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=reality&sni=apple.com&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=a1b2c3d4#SG-VLESS\n\
             hysteria2://hy2pass@hy.example.com:8443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=opw#JP-HY2\n"
        );

        let nodes = parse_subscription(&input).unwrap();
        assert_eq!(nodes.len(), 5);
        assert_eq!(nodes[0].protocol, ProxyProtocol::Vmess);
        assert_eq!(nodes[0].ws_path.as_deref(), Some("/v2"));
        assert!(nodes[0].skip_cert_verify);
        assert_eq!(nodes[1].server, "2001:db8::1");
        assert_eq!(nodes[1].port, 8388);
        assert_eq!(nodes[2].network.as_deref(), Some("ws"));
        assert_eq!(nodes[4].obfs.as_deref(), Some("salamander"));

        if let Some(bin) = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            let mut cfg = AppConfig::clean_default();
            for n in nodes {
                cfg.policy_groups[0].members.push(n.tag.clone());
                cfg.nodes.push(n);
            }
            let compiled = SingBoxCompiler::compile(&cfg);
            let path = std::env::temp_dir().join("netprism-check-sub-formats.json");
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let out = std::process::Command::new(bin)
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
    fn parses_surge_conf_proxy_section() {
        let conf = r#"
[General]
loglevel = notify

[Proxy]
JP-Surge-SS = ss, jp.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
US-Surge-Trojan = trojan, us.example.com, 443, password=trpass, sni=us.example.com, skip-cert-verify=true
"#;
        let nodes = parse_subscription(conf).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "JP-Surge-SS");
        assert_eq!(nodes[0].protocol, ProxyProtocol::Shadowsocks);
        assert_eq!(nodes[0].method_or_flow, "aes-256-gcm");
        assert_eq!(nodes[1].tag, "US-Surge-Trojan");
        assert_eq!(nodes[1].protocol, ProxyProtocol::Trojan);
        assert!(nodes[1].skip_cert_verify);
    }

    #[test]
    fn parses_clash_and_surge_policy_groups_and_validates_singbox() {
        let clash = r#"
proxies:
  - { name: "HK-01", type: trojan, server: hk1.example.com, port: 443, password: pw }
  - { name: "JP-01", type: hysteria2, server: jp1.example.com, port: 8443, password: pw, sni: jp1.example.com }
  - { name: "US-01", type: ss, server: us1.example.com, port: 8388, cipher: aes-256-gcm, password: pw }
proxy-groups:
  - name: "Auto-HK-JP"
    type: url-test
    include-all: true
    filter: "HK|JP"
    url: "https://www.gstatic.com/generate_204"
  - name: "Main"
    type: select
    proxies: ["Auto-HK-JP", "US-01", "DIRECT", "REJECT"]
"#;
        let bundle = parse_subscription_bundle(clash).unwrap();
        assert_eq!(bundle.nodes.len(), 3);
        assert_eq!(bundle.groups.len(), 2);
        assert_eq!(bundle.groups[0].tag, "Auto-HK-JP");
        assert_eq!(bundle.groups[0].members, vec!["HK-01", "JP-01"]);
        assert_eq!(bundle.groups[1].members, vec!["Auto-HK-JP", "US-01", "DIRECT", "BLOCK"]);

        let surge = r#"
[Proxy]
HK-S = trojan, hk.example.com, 443, password=pw
JP-S = ss, jp.example.com, 8388, encrypt-method=aes-256-gcm, password=pw

[Proxy Group]
Game = select, HK-S, JP-S, DIRECT
Auto = url-test, HK-S, JP-S, url=https://www.gstatic.com/generate_204
"#;
        let sbundle = parse_subscription_bundle(surge).unwrap();
        assert_eq!(sbundle.groups.len(), 2);
        assert_eq!(sbundle.groups[0].tag, "Game");
        assert_eq!(sbundle.groups[1].kind, PolicyGroupKind::UrlTest);

        if let Some(bin) = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            let mut cfg = AppConfig::clean_default();
            cfg.nodes.extend(bundle.nodes);
            cfg.policy_groups.extend(bundle.groups);
            let compiled = SingBoxCompiler::compile(&cfg);
            let path = std::env::temp_dir().join("netprism-check-sub-groups.json");
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let out = std::process::Command::new(bin)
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
    fn parses_clash_and_surge_rules_and_roundtrips_export_and_uri() {
        let clash = r#"
proxies:
  - { name: "HK-Edge", type: trojan, server: hk.example.com, port: 443, password: pw, sni: hk.example.com }
  - { name: "JP-HY2", type: hysteria2, server: jp.example.com, port: 8443, password: pw2, sni: jp.example.com }
proxy-groups:
  - { name: "Auto", type: url-test, proxies: ["HK-Edge", "JP-HY2"], url: "https://www.gstatic.com/generate_204" }
rules:
  - DOMAIN-SUFFIX,example.org,Auto
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - DST-PORT,22,DIRECT
  - GEOSITE,category-ads-all,REJECT
  - GEOIP,cn,DIRECT
  - MATCH,Auto
"#;
        let bundle = parse_subscription_bundle(clash).unwrap();
        assert_eq!(bundle.rules.len(), 5);
        assert_eq!(bundle.rules[0].kind, RuleKind::DomainSuffix);
        assert_eq!(bundle.rules[0].target_outbound, "Auto");
        assert_eq!(bundle.rules[1].kind, RuleKind::IpCidr);
        assert_eq!(bundle.rules[1].target_outbound, "DIRECT");
        assert_eq!(bundle.rules[2].kind, RuleKind::Port);
        assert_eq!(bundle.rules[3].target_outbound, "BLOCK");
        assert_eq!(bundle.rules[4].kind, RuleKind::GeoIp);

        let mut cfg = AppConfig::clean_default();
        cfg.nodes.extend(bundle.nodes.clone());
        cfg.policy_groups.extend(bundle.groups.clone());
        cfg.route_rules = bundle.rules.clone();
        let surge_text = export_surge_conf(&cfg);
        assert!(surge_text.contains("[Proxy]"));
        assert!(surge_text.contains("[Proxy Group]"));
        assert!(surge_text.contains("[Rule]"));
        let reparsed = parse_subscription_bundle(&surge_text).unwrap();
        assert!(reparsed.nodes.iter().any(|n| n.tag == "HK-Edge"));
        assert!(reparsed.rules.iter().any(|r| r.pattern == "example.org"));

        let uri = format_node_uri(&bundle.nodes[0]);
        assert!(uri.starts_with("trojan://"));
        let uri_nodes = parse_subscription(&uri).unwrap();
        assert_eq!(uri_nodes.len(), 1);
        assert_eq!(uri_nodes[0].tag, "HK-Edge");
        assert_eq!(uri_nodes[0].port, 443);

        let manifest_assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/sing-box");
        if manifest_assets.exists() {
            let compiled = SingBoxCompiler::compile(&cfg);
            let path = std::env::temp_dir().join("netprism-check-sub-rules.json");
            std::fs::write(&path, serde_json::to_string_pretty(&compiled).unwrap()).unwrap();
            let out = std::process::Command::new(&manifest_assets)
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
    fn parses_wireguard_ssh_and_runs_subscription_pipeline() {
        let uris = [
            "wireguard://PRIVKEY123@162.159.192.1:2408?publickey=PUBKEY456&address=172.16.0.2/32&mtu=1280#CF-WARP",
            "ssh://alice:s3cr3t@jump.example.net:2222#Jump-SSH",
        ]
        .join("\n");
        let parsed = parse_subscription(&uris).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].protocol, ProxyProtocol::WireGuard);
        assert_eq!(parsed[0].wg_peer_public_key.as_deref(), Some("PUBKEY456"));
        assert_eq!(parsed[0].wg_local_address.as_deref(), Some("172.16.0.2/32"));
        assert_eq!(parsed[0].wg_mtu, Some(1280));
        assert!(format_node_uri(&parsed[0]).starts_with("wireguard://"));

        assert_eq!(parsed[1].protocol, ProxyProtocol::Ssh);
        assert_eq!(parsed[1].method_or_flow, "alice");
        assert_eq!(parsed[1].password_or_uuid, "s3cr3t");
        assert_eq!(parsed[1].port, 2222);
        assert!(format_node_uri(&parsed[1]).starts_with("ssh://alice:s3cr3t@"));

        let mut ad = empty_node("剩余流量: 99GB".into(), ProxyProtocol::Shadowsocks, "1.1.1.1".into(), 443);
        ad.password_or_uuid = "pw".into();
        let mut hk1 = empty_node("[Old] HK-01".into(), ProxyProtocol::Trojan, "hk.test".into(), 443);
        hk1.password_or_uuid = "pw".into();
        let mut hk_dup = empty_node("[Old] HK-01 dup".into(), ProxyProtocol::Trojan, "hk.test".into(), 443);
        hk_dup.password_or_uuid = "pw".into();
        let jp = empty_node("[Old] JP-01".into(), ProxyProtocol::Trojan, "jp.test".into(), 443);

        let cleaned = apply_subscription_pipeline(
            vec![ad, hk1, hk_dup, jp],
            Some("HK|JP"),
            Some("剩余|流量|过期|官网"),
            Some(r"^\[Old\]\s*"),
            Some("Edge-"),
        );
        assert_eq!(cleaned.len(), 2);
        assert_eq!(cleaned[0].tag, "Edge-HK-01");
        assert_eq!(cleaned[1].tag, "Edge-JP-01");
    }

    #[test]
    fn parses_clash_proxy_providers_and_use_groups() {
        let yaml = r#"
proxy-providers:
  main_pool:
    type: http
    url: "https://provider.example.com/nodes.yaml"
    interval: 3600
  local_ignored:
    type: file
    path: ./local.yaml
proxy-groups:
  - name: "HK-Auto"
    type: url-test
    use:
      - main_pool
    filter: "HK"
    exclude-filter: "过期"
  - name: "Manual"
    type: select
    proxies:
      - HK-Auto
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,HK-Auto
"#;
        let bundle = parse_subscription_bundle(yaml).unwrap();
        assert_eq!(
            bundle.proxy_provider_urls,
            vec!["https://provider.example.com/nodes.yaml".to_string()]
        );
        assert!(bundle.groups.iter().any(|g| g.tag == "HK-Auto"));
        assert!(bundle.groups.iter().any(|g| g.tag == "Manual"));
        assert_eq!(bundle.rules.len(), 1);
    }

    #[test]
    fn audit_percent_decode_yaml_anchors_and_transit_dedup() {
        // Strict RFC 3986 percent decoding preserves '+' and '&'.
        assert_eq!(percent_decode_lossy("abc+def&ghi%20jkl"), "abc+def&ghi jkl");
        assert_eq!(percent_decode_lossy("HK+01&VIP%231"), "HK+01&VIP#1");

        // YAML anchor merge keys (`<<: *base`) expand cleanly.
        let yaml = r#"
x-base: &base
  type: trojan
  server: edge.example.com
  port: 443
  tls: true
proxies:
  - name: "Node-A"
    <<: *base
    password: "pw-a"
  - name: "Node-B"
    <<: *base
    password: "pw-b"
"#;
        let bundle = parse_subscription_bundle(yaml).unwrap();
        assert_eq!(bundle.nodes.len(), 2);
        assert_eq!(bundle.nodes[0].server, "edge.example.com");
        assert_eq!(bundle.nodes[1].password_or_uuid, "pw-b");

        // Transit/CDN nodes sharing server:port with distinct credentials are preserved!
        let piped = apply_subscription_pipeline(bundle.nodes, None, None, None, None);
        assert_eq!(piped.len(), 2);
    }

    #[test]
    fn parses_local_singbox_json_endpoints_ssh_and_single_object() {
        let full_cfg = r#"{
  "outbounds": [
    {
      "type": "ssh",
      "tag": "Bastion-SSH",
      "server": "bastion.example.com",
      "server_port": 2222,
      "user": "ops",
      "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO"
    }
  ],
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "Home-WG",
      "mtu": 1408,
      "address": ["10.7.0.2/32"],
      "private_key": "PRIVKEY",
      "peers": [
        {
          "address": "wg.example.com",
          "port": 51820,
          "public_key": "PEERPUBKEY"
        }
      ]
    }
  ]
}"#;
        let nodes = parse_subscription(full_cfg).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, ProxyProtocol::Ssh);
        assert_eq!(nodes[0].method_or_flow, "ops");
        assert!(nodes[0].ssh_private_key.as_deref().unwrap_or("").contains("OPENSSH"));
        assert_eq!(nodes[1].protocol, ProxyProtocol::WireGuard);
        assert_eq!(nodes[1].server, "wg.example.com");
        assert_eq!(nodes[1].port, 51820);
        assert_eq!(nodes[1].wg_peer_public_key.as_deref(), Some("PEERPUBKEY"));
        assert_eq!(nodes[1].wg_local_address.as_deref(), Some("10.7.0.2/32"));
        assert_eq!(nodes[1].wg_mtu, Some(1408));

        let single = r#"{"type":"vless","tag":"Single-VLESS","server":"v.example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"v.example.com"}}"#;
        let one = parse_subscription(single).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].tag, "Single-VLESS");
        assert_eq!(one[0].protocol, ProxyProtocol::Vless);

        let arr = r#"[{"type":"socks","tag":"Local-Socks","server":"127.0.0.1","server_port":1080}]"#;
        let list = parse_subscription(arr).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].tag, "Local-Socks");
        assert_eq!(list[0].protocol, ProxyProtocol::Socks5);
    }

    #[test]
    fn parses_flowercloud_ss_obfs_plugin_utls_ws_early_data_and_clash_hosts() {
        let yaml = r#"
hosts:
  "edge.flower.example": "198.51.100.10"
dns:
  fake-ip-filter:
    - "+.lan"
    - "*.msftconnecttest.com"
    - "geosite:cn"
proxies:
  - name: "HK-Flower-SS"
    type: ss
    server: edge.flower.example
    port: 443
    cipher: aes-128-gcm
    password: secret
    udp: true
    udp-over-tcp: true
    plugin: obfs
    plugin-opts:
      mode: tls
      host: www.bing.com
  - name: "JP-Trojan-WS"
    type: trojan
    server: jp.flower.example
    port: 443
    password: pw
    sni: cdn.example.com
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /ws
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
      headers:
        Host: cdn.example.com
  - name: "SG-HY2"
    type: hysteria2
    server: sg.flower.example
    port: 8443
    password: pw
    up: "50 Mbps"
    down: "300 Mbps"
  - name: "US-TUIC"
    type: tuic
    server: us.flower.example
    port: 8443
    uuid: "11111111-1111-1111-1111-111111111111"
    password: pw
    congestion-controller: bbr
"#;
        let bundle = parse_subscription_bundle(yaml).unwrap();
        assert_eq!(bundle.nodes.len(), 4);
        assert_eq!(bundle.hosts.len(), 1);
        assert_eq!(bundle.hosts[0].domain, "edge.flower.example");
        assert_eq!(bundle.hosts[0].ip, "198.51.100.10");
        assert_eq!(bundle.fake_ip_excludes, vec!["lan", "msftconnecttest.com"]);

        let ss = &bundle.nodes[0];
        assert_eq!(ss.plugin.as_deref(), Some("obfs-local"));
        assert_eq!(ss.plugin_opts.as_deref(), Some("obfs=tls;obfs-host=www.bing.com"));
        assert!(ss.udp_over_tcp);

        let tr = &bundle.nodes[1];
        assert_eq!(tr.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(tr.ws_max_early_data, Some(2048));
        assert_eq!(tr.ws_early_data_header.as_deref(), Some("Sec-WebSocket-Protocol"));

        let hy = &bundle.nodes[2];
        assert_eq!(hy.hy2_up_mbps, Some(50));
        assert_eq!(hy.hy2_down_mbps, Some(300));

        let tuic = &bundle.nodes[3];
        assert_eq!(tuic.tuic_congestion.as_deref(), Some("bbr"));

        // SIP003 ss:// URI with plugin query parameter
        let uri = "ss://YWVzLTEyOC1nY206c2VjcmV0@1.2.3.4:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dwww.bing.com#HK-SIP003";
        let sip = parse_subscription(uri).unwrap();
        assert_eq!(sip.len(), 1);
        assert_eq!(sip[0].plugin.as_deref(), Some("obfs-local"));
        assert_eq!(sip[0].plugin_opts.as_deref(), Some("obfs=tls;obfs-host=www.bing.com"));
    }

    #[test]
    fn parses_synthetic_flowercloud_flow_mapping_proxies_with_obfs_and_udp_false() {
        let yaml = r#"
unified-delay: true
ipv6: false
dns:
  enable: true
  fake-ip-filter:
    - "*.lan"
    - "+.msftconnecttest.com"
    - "+.relay.example.invalid"
proxies:
  - {name: 🇭🇰 香港高级 IEPL 专线 1, server: hk.relay.example.invalid, port: 12002, type: ss, cipher: aes-128-gcm, password: synthetic-password, plugin: obfs, plugin-opts: {mode: http, host: fake.example.com}, udp: false}
  - {name: 🇯🇵 日本高级 IEPL 专线 1, server: jp.relay.example.invalid, port: 12012, type: ss, cipher: aes-128-gcm, password: synthetic-password, plugin: obfs, plugin-opts: {mode: http, host: fake.example.com}, udp: false}
proxy-groups:
  - name: Proxies
    type: select
    proxies:
      - 🇭🇰 香港高级 IEPL 专线 1
      - 🇯🇵 日本高级 IEPL 专线 1
rules:
  - MATCH,Proxies
"#;
        let bundle = parse_subscription_bundle(yaml).unwrap();
        assert_eq!(bundle.nodes.len(), 2);
        for n in &bundle.nodes {
            assert_eq!(n.protocol, ProxyProtocol::Shadowsocks);
            assert_eq!(n.plugin.as_deref(), Some("obfs-local"));
            assert_eq!(
                n.plugin_opts.as_deref(),
                Some("obfs=http;obfs-host=fake.example.com")
            );
            assert!(!n.udp);
        }
    }
}