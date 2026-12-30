use crate::model::{ProxyNode, ProxyProtocol};
use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

/// Parses a proxy subscription payload from either:
/// - Surge `.conf` (`[Proxy]` section)
/// - Clash / Mihomo YAML (`proxies:` section)
/// - Plain URI list (`ss://`, `trojan://`, `vless://`, `hysteria2://`, `hy2://`, `socks5://`)
/// - Base64-encoded URI list
pub fn parse_subscription(input: &str) -> Result<Vec<ProxyNode>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.contains("[Proxy]") {
        let nodes = parse_surge_conf(trimmed);
        if !nodes.is_empty() {
            return Ok(nodes);
        }
    }

    if trimmed.contains("proxies:") {
        if let Ok(nodes) = parse_clash_yaml(trimmed) {
            if !nodes.is_empty() {
                return Ok(nodes);
            }
        }
    }

    if let Ok(nodes) = parse_uri_lines(trimmed) {
        if !nodes.is_empty() {
            return Ok(nodes);
        }
    }

    if let Some(decoded) = decode_base64_flexible(trimmed) {
        let nodes = parse_uri_lines(&decoded)?;
        if !nodes.is_empty() {
            return Ok(nodes);
        }
    }

    bail!("未能识别订阅格式，仅支持 Surge [Proxy]、Clash YAML 或常见节点链接")
}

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
        let proto = match parts[0].to_ascii_lowercase().as_str() {
            "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
            "trojan" => ProxyProtocol::Trojan,
            "vless" => ProxyProtocol::Vless,
            "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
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
        let mut password_or_uuid = String::new();
        let mut method_or_flow = String::new();
        let mut sni = None;
        let mut udp = proto.supports_udp();
        let mut tls = matches!(
            proto,
            ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Vless
        ) || parts[0].to_ascii_lowercase().contains("tls")
            || parts[0].eq_ignore_ascii_case("https");

        for kv in &parts[3..] {
            if let Some((k, v)) = kv.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                match k.as_str() {
                    "password" | "uuid" => password_or_uuid = v.to_string(),
                    "encrypt-method" | "method" => method_or_flow = v.to_string(),
                    "sni" => sni = Some(v.to_string()),
                    "tls" => tls = v.eq_ignore_ascii_case("true"),
                    "udp-relay" => udp = v.eq_ignore_ascii_case("true"),
                    _ => {}
                }
            }
        }

        nodes.push(ProxyNode {
            id: Uuid::new_v4().to_string(),
            tag: name.trim().to_string(),
            protocol: proto,
            server,
            port,
            password_or_uuid,
            method_or_flow,
            tls,
            sni,
            reality_public_key: None,
            reality_short_id: None,
            udp,
            latency_ms: None,
        });
    }

    nodes
}

fn decode_base64_flexible(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct ClashDocument {
    #[serde(default)]
    proxies: Vec<ClashProxy>,
}

#[derive(Debug, Deserialize)]
struct ClashProxy {
    name: String,
    #[serde(rename = "type")]
    proxy_type: String,
    server: String,
    port: u16,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    cipher: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    servername: Option<String>,
    #[serde(default = "default_true")]
    udp: bool,
    #[serde(rename = "reality-opts", default)]
    reality_opts: Option<ClashRealityOpts>,
}

#[derive(Debug, Deserialize)]
struct ClashRealityOpts {
    #[serde(rename = "public-key", default)]
    public_key: Option<String>,
    #[serde(rename = "short-id", default)]
    short_id: Option<String>,
}

fn default_true() -> bool {
    true
}

fn parse_clash_yaml(input: &str) -> Result<Vec<ProxyNode>> {
    let doc: ClashDocument = serde_yaml::from_str(input)?;
    let mut nodes = Vec::new();

    for p in doc.proxies {
        let protocol = match p.proxy_type.to_ascii_lowercase().as_str() {
            "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
            "trojan" => ProxyProtocol::Trojan,
            "vless" => ProxyProtocol::Vless,
            "vmess" => ProxyProtocol::Vmess,
            "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
            "tuic" => ProxyProtocol::Tuic,
            "socks5" | "socks" => ProxyProtocol::Socks5,
            "http" => ProxyProtocol::Http,
            _ => continue,
        };

        let password_or_uuid = p.password.or(p.uuid).unwrap_or_default();
        let method_or_flow = p.cipher.or(p.flow).unwrap_or_default();
        let tls = p
            .tls
            .unwrap_or(matches!(
                protocol,
                ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Tuic
            ));
        let sni = p.sni.or(p.servername);
        let (reality_public_key, reality_short_id) = match p.reality_opts {
            Some(opts) => (opts.public_key, opts.short_id),
            None => (None, None),
        };

        nodes.push(ProxyNode {
            id: Uuid::new_v4().to_string(),
            tag: p.name,
            protocol,
            server: p.server,
            port: p.port,
            password_or_uuid,
            method_or_flow,
            tls,
            sni,
            reality_public_key,
            reality_short_id,
            udp: p.udp,
            latency_ms: None,
        });
    }

    Ok(nodes)
}

fn parse_uri_lines(input: &str) -> Result<Vec<ProxyNode>> {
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
    Ok(nodes)
}

fn parse_single_uri(raw: &str) -> Option<ProxyNode> {
    if raw.starts_with("ss://") {
        return parse_ss_uri(raw);
    }
    let url = Url::parse(raw).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "trojan" => ProxyProtocol::Trojan,
        "vless" => ProxyProtocol::Vless,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "socks5" | "socks" => ProxyProtocol::Socks5,
        _ => return None,
    };

    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(match protocol {
        ProxyProtocol::Socks5 => 1080,
        _ => 443,
    });
    let tag = url
        .fragment()
        .map(percent_decode_lossy)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}-{}", protocol.short_label(), server));

    let password_or_uuid = percent_decode_lossy(url.username());
    let mut sni = None;
    let mut flow = String::new();
    let mut security = String::new();
    let mut pbk = None;
    let mut sid = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "sni" | "peer" => sni = Some(v.to_string()),
            "flow" => flow = v.to_string(),
            "security" => security = v.to_string(),
            "pbk" => pbk = Some(v.to_string()),
            "sid" => sid = Some(v.to_string()),
            _ => {}
        }
    }

    let tls = matches!(protocol, ProxyProtocol::Trojan | ProxyProtocol::Hysteria2)
        || matches!(security.as_str(), "tls" | "reality");

    Some(ProxyNode {
        id: Uuid::new_v4().to_string(),
        tag,
        protocol,
        server,
        port,
        password_or_uuid,
        method_or_flow: flow,
        tls,
        sni,
        reality_public_key: pbk,
        reality_short_id: sid,
        udp: protocol.supports_udp(),
        latency_ms: None,
    })
}

fn parse_ss_uri(raw: &str) -> Option<ProxyNode> {
    let rest = raw.strip_prefix("ss://")?;
    let (body, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };

    let (method, password, server, port) = if let Some((userinfo, hostport)) = body.split_once('@') {
        let decoded = decode_base64_flexible(userinfo)
            .unwrap_or_else(|| percent_decode_lossy(userinfo));
        let (method, password) = decoded.split_once(':')?;
        let (server, port_str) = hostport.split_once(':')?;
        let port = port_str.split('?').next()?.parse::<u16>().ok()?;
        (
            method.to_string(),
            password.to_string(),
            server.to_string(),
            port,
        )
    } else {
        let decoded = decode_base64_flexible(body)?;
        let (cred, hostport) = decoded.split_once('@')?;
        let (method, password) = cred.split_once(':')?;
        let (server, port_str) = hostport.split_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        (
            method.to_string(),
            password.to_string(),
            server.to_string(),
            port,
        )
    };

    let tag = fragment
        .map(percent_decode_lossy)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SS-{}", server));

    Some(ProxyNode {
        id: Uuid::new_v4().to_string(),
        tag,
        protocol: ProxyProtocol::Shadowsocks,
        server,
        port,
        password_or_uuid: password,
        method_or_flow: method,
        tls: false,
        sni: None,
        reality_public_key: None,
        reality_short_id: None,
        udp: true,
        latency_ms: None,
    })
}

fn percent_decode_lossy(input: &str) -> String {
    url::form_urlencoded::parse(format!("v={}", input).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| input.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_yaml_proxies() {
        let yaml = r#"
proxies:
  - name: "JP-Game"
    type: hysteria2
    server: jp.example.com
    port: 8443
    password: secret
    sni: jp.example.com
    udp: true
  - name: "SG-VLESS"
    type: vless
    server: sg.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.cloudflare.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: pub123
      short-id: abcd
"#;
        let nodes = parse_subscription(yaml).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "JP-Game");
        assert_eq!(nodes[0].protocol, ProxyProtocol::Hysteria2);
        assert_eq!(nodes[1].tag, "SG-VLESS");
        assert_eq!(nodes[1].protocol, ProxyProtocol::Vless);
        assert_eq!(nodes[1].reality_public_key.as_deref(), Some("pub123"));
    }

    #[test]
    fn parses_uri_subscription_lines() {
        let ss_user = STANDARD_NO_PAD.encode("aes-256-gcm:mypassword");
        let input = format!(
            "ss://{}@ss.example.com:8388#HK-SS\n\
             trojan://trpass@tr.example.com:443?sni=tr.example.com#US-Trojan\n\
             vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=reality&sni=apple.com&pbk=pk1&sid=01#SG-VLESS\n\
             hysteria2://hy2pass@hy.example.com:8443?sni=hy.example.com#JP-HY2\n",
            ss_user
        );

        let nodes = parse_subscription(&input).unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].tag, "HK-SS");
        assert_eq!(nodes[0].protocol, ProxyProtocol::Shadowsocks);
        assert_eq!(nodes[0].method_or_flow, "aes-256-gcm");
        assert_eq!(nodes[1].tag, "US-Trojan");
        assert_eq!(nodes[1].protocol, ProxyProtocol::Trojan);
        assert_eq!(nodes[2].tag, "SG-VLESS");
        assert_eq!(nodes[2].reality_public_key.as_deref(), Some("pk1"));
        assert_eq!(nodes[3].tag, "JP-HY2");
        assert_eq!(nodes[3].protocol, ProxyProtocol::Hysteria2);
    }

    #[test]
    fn parses_base64_encoded_subscription() {
        let raw = "trojan://pass@a.example.com:443#NodeA\nhysteria2://pass@b.example.com:443#NodeB";
        let b64 = STANDARD.encode(raw);
        let nodes = parse_subscription(&b64).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "NodeA");
        assert_eq!(nodes[1].tag, "NodeB");
    }

    #[test]
    fn parses_surge_conf_proxy_section() {
        let conf = r#"
[General]
loglevel = notify

[Proxy]
JP-Surge-SS = ss, jp.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
US-Surge-Trojan = trojan, us.example.com, 443, password=trpass, sni=us.example.com
"#;
        let nodes = parse_subscription(conf).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "JP-Surge-SS");
        assert_eq!(nodes[0].protocol, ProxyProtocol::Shadowsocks);
        assert_eq!(nodes[0].method_or_flow, "aes-256-gcm");
        assert_eq!(nodes[1].tag, "US-Surge-Trojan");
        assert_eq!(nodes[1].protocol, ProxyProtocol::Trojan);
    }
}
