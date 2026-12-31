use crate::model::{CronScript, RewriteRule, RouteRule, RuleKind, SurgeModule};
use uuid::Uuid;

/// Parses a standard Surge `.sgmodule` text definition into a `SurgeModule`.
/// Supports `#!name`, `#!desc`, `[Rule]`, `[URL Rewrite]`, `[Header Rewrite]`,
/// `[Script]`, and `[MITM] hostname`.
pub fn parse_sgmodule(input: &str) -> SurgeModule {
    let mut name = String::new();
    let mut desc = String::new();
    let mut section = String::new();
    let mut rules = Vec::new();
    let mut rewrite_rules = Vec::new();
    let mut mitm_hostnames = Vec::new();
    let mut cron_scripts = Vec::new();

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix("#!") {
            if let Some(v) = meta.strip_prefix("name=") {
                name = v.trim().to_string();
            } else if let Some(v) = meta.strip_prefix("desc=") {
                desc = v.trim().to_string();
            }
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        match section.as_str() {
            "rule" => {
                if let Some(rr) = parse_rule_line(line) {
                    rules.push(rr);
                }
            }
            "url rewrite" => {
                if let Some(rw) = parse_url_rewrite_line(line) {
                    rewrite_rules.push(rw);
                }
            }
            "header rewrite" => {
                if let Some(rw) = parse_header_rewrite_line(line) {
                    rewrite_rules.push(rw);
                }
            }
            "script" => {
                if let Some((rw_opt, cron_opt)) = parse_script_line(line) {
                    if let Some(rw) = rw_opt {
                        rewrite_rules.push(rw);
                    }
                    if let Some(cron) = cron_opt {
                        cron_scripts.push(cron);
                    }
                }
            }
            "mitm" => {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("hostname") {
                        for item in v.split(',') {
                            let clean = item
                                .trim()
                                .trim_start_matches("%APPEND%")
                                .trim_start_matches("%INSERT%")
                                .trim();
                            if !clean.is_empty() {
                                mitm_hostnames.push(clean.to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if name.is_empty() {
        name = "导入的 Surge 模块".into();
    }
    if desc.is_empty() {
        desc = format!(
            "规则 {} 条 · 改写 {} 条 · MITM 域名 {} 个",
            rules.len(),
            rewrite_rules.len(),
            mitm_hostnames.len()
        );
    }

    SurgeModule {
        id: format!("sgm-{}", &Uuid::new_v4().to_string()[..8]),
        name,
        description: desc,
        enabled: true,
        rules,
        rewrite_rules,
        mitm_hostnames,
        cron_scripts,
    }
}

fn parse_rule_line(line: &str) -> Option<RouteRule> {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 3 {
        return None;
    }
    let kind = match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" => RuleKind::Domain,
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
        "IP-CIDR" | "IP-CIDR6" => RuleKind::IpCidr,
        "DEST-PORT" | "DST-PORT" => RuleKind::Port,
        "PROCESS-NAME" => RuleKind::ProcessName,
        "RULE-SET" => RuleKind::RuleSet,
        "GEOSITE" => RuleKind::GeoSite,
        "GEOIP" => RuleKind::GeoIp,
        _ => return None,
    };
    let target = match parts[2].to_ascii_uppercase().as_str() {
        "REJECT" | "REJECT-TINYGIF" | "REJECT-DROP" | "REJECT-NO-DROP" | "BLOCK" => {
            "BLOCK".to_string()
        }
        "DIRECT" => "DIRECT".to_string(),
        "PROXY" => "Proxy".to_string(),
        _ => parts[2].to_string(),
    };
    Some(RouteRule {
        id: Uuid::new_v4().to_string(),
        kind,
        pattern: parts[1].to_string(),
        target_outbound: target,
        note: "sgmodule".into(),
        enabled: true,
        source_id: None,
    })
}

fn parse_url_rewrite_line(line: &str) -> Option<RewriteRule> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 3 {
        return None;
    }
    let pattern = cols[0].to_string();
    let target = cols[1];
    let action = cols[2].to_ascii_lowercase();
    let is_reject = action.starts_with("reject");
    let redirect_status = match action.as_str() {
        "301" => Some(301),
        "307" => Some(307),
        "302" => Some(302),
        _ => None,
    };

    Some(RewriteRule {
        id: Uuid::new_v4().to_string(),
        name: format!("URL Rewrite {}", truncate(&pattern, 28)),
        enabled: true,
        host_contains: String::new(),
        path_contains: String::new(),
        add_request_headers: Vec::new(),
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
        url_regex: Some(pattern),
        url_redirect: if is_reject {
            None
        } else {
            Some(target.to_string())
        },
        url_redirect_status: redirect_status,
        reject: is_reject,
    })
}

fn parse_header_rewrite_line(line: &str) -> Option<RewriteRule> {
    let cols: Vec<&str> = line.splitn(5, char::is_whitespace).collect();
    if cols.len() < 4 {
        return None;
    }
    let phase = cols[0].to_ascii_lowercase();
    let regex_or_url = cols[1].to_string();
    let op = cols[2].to_ascii_lowercase();
    let key = cols[3].trim().to_string();
    let is_del = op.contains("header-del");
    let is_add_rep = op.contains("header-add") || op.contains("header-replace");
    if !is_del && !is_add_rep {
        return None;
    }
    let is_resp = phase.contains("response");

    let (req_h, del_req_h, resp_h, del_resp_h) = if is_del {
        if is_resp {
            (Vec::new(), Vec::new(), Vec::new(), vec![key.clone()])
        } else {
            (Vec::new(), vec![key.clone()], Vec::new(), Vec::new())
        }
    } else {
        let val = cols.get(4)?.trim().trim_matches('"').to_string();
        if is_resp {
            (Vec::new(), Vec::new(), vec![(key.clone(), val)], Vec::new())
        } else {
            (vec![(key.clone(), val)], Vec::new(), Vec::new(), Vec::new())
        }
    };
    Some(RewriteRule {
        id: Uuid::new_v4().to_string(),
        name: format!(
            "Header {} {} ({})",
            if is_del { "DEL" } else { "SET" },
            key,
            phase
        ),
        enabled: true,
        host_contains: String::new(),
        path_contains: String::new(),
        add_request_headers: req_h,
        del_request_headers: del_req_h,
        add_response_headers: resp_h,
        del_response_headers: del_resp_h,
        map_local_status: None,
        map_local_body: None,
        map_local_content_type: None,
        map_local_file: None,
        map_remote_url: None,
        body_replace_from: None,
        body_replace_to: None,
        script: None,
        script_url: None,
        url_regex: Some(regex_or_url),
        url_redirect: None,
        url_redirect_status: None,
        reject: false,
    })
}

fn parse_script_line(line: &str) -> Option<(Option<RewriteRule>, Option<CronScript>)> {
    let (script_name, rest) = line.split_once('=')?;
    let name = script_name.trim().to_string();
    let mut script_type = String::new();
    let mut pattern = None;
    let mut script_content = None;
    let mut script_url = None;
    for part in split_csv_quote_aware(rest) {
        let kv = part.trim();
        if let Some((k, v)) = kv.split_once('=') {
            let val = v.trim().trim_matches('"');
            match k.trim().to_ascii_lowercase().as_str() {
                "type" => script_type = val.to_ascii_lowercase(),
                "pattern" => pattern = Some(val.to_string()),
                "script-content" => script_content = Some(val.to_string()),
                "script-path" => {
                    if val.starts_with("http://") || val.starts_with("https://") {
                        script_url = Some(val.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if script_type == "cron" {
        return Some((
            None,
            Some(CronScript {
                id: format!("cron-{}", &Uuid::new_v4().to_string()[..8]),
                name,
                enabled: true,
                interval_secs: 300,
                script: script_content.unwrap_or_default(),
                script_url,
                last_run: String::new(),
                last_output: String::new(),
            }),
        ));
    }
    Some((
        Some(RewriteRule {
            id: Uuid::new_v4().to_string(),
            name,
            enabled: true,
            host_contains: String::new(),
            path_contains: String::new(),
            add_request_headers: Vec::new(),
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
            script: script_content,
            script_url,
            url_regex: pattern,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }),
        None,
    ))
}

fn split_csv_quote_aware(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut brace_depth: usize = 0;
    let mut prev_escape = false;
    for ch in input.chars() {
        if prev_escape {
            cur.push(ch);
            prev_escape = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            prev_escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if !in_quotes {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth = brace_depth.saturating_sub(1);
            } else if ch == ',' && brace_depth == 0 {
                out.push(std::mem::take(&mut cur));
                continue;
            }
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::should_mitm_host;

    #[test]
    fn parses_full_surge_sgmodule() {
        let sample = r#"
#!name=NetPrism Demo Module
#!desc=去广告与重定向示例

[Rule]
DOMAIN-SUFFIX,tracker.example.com,REJECT
DOMAIN,api.game.jp,JP-Game-HY2
IP-CIDR,172.16.0.0/12,DIRECT

[URL Rewrite]
^https?://ads\.example\.com/ _ reject
^https?://old\.example\.com/(.*)$ https://new.example.com/$1 302

[Header Rewrite]
http-request ^https://api\.dev\.local/ header-add X-Module-Test ok

[MITM]
hostname = %APPEND% api.example.com, *.dev.local, -*.apple.com
"#;
        let m = parse_sgmodule(sample);
        assert_eq!(m.name, "NetPrism Demo Module");
        assert_eq!(m.desc_or_default(), "去广告与重定向示例");
        assert_eq!(m.rules.len(), 3);
        assert_eq!(m.rules[0].target_outbound, "BLOCK");
        assert_eq!(m.rewrite_rules.len(), 3);
        assert!(m.rewrite_rules[0].reject);
        assert_eq!(
            m.rewrite_rules[1].url_redirect.as_deref(),
            Some("https://new.example.com/$1")
        );
        assert_eq!(
            m.mitm_hostnames,
            vec!["api.example.com", "*.dev.local", "-*.apple.com"]
        );

        assert!(!should_mitm_host("push.apple.com", &m.mitm_hostnames));
        assert!(should_mitm_host("sub.dev.local", &m.mitm_hostnames));
        assert!(!should_mitm_host("other.com", &m.mitm_hostnames));
    }

    #[test]
    fn parses_header_del_redirect_status_and_dest_port_rules() {
        let sample = r#"
#!name=Extra Directives
[Rule]
DEST-PORT,22,DIRECT
DST-PORT,5353,DIRECT

[URL Rewrite]
^https?://a\.example\.com/(.*)$ https://b.example.com/$1 307

[Header Rewrite]
http-response ^https://api\.example\.com/ header-del X-Powered-By
http-request ^https://api\.example\.com/ header-del User-Agent
"#;
        let m = parse_sgmodule(sample);
        assert_eq!(m.rules.len(), 2);
        assert_eq!(m.rules[0].kind, RuleKind::Port);
        assert_eq!(m.rules[0].pattern, "22");
        assert_eq!(m.rewrite_rules[0].url_redirect_status, Some(307));
        assert_eq!(m.rewrite_rules[1].del_response_headers, vec!["X-Powered-By"]);
        assert_eq!(m.rewrite_rules[2].del_request_headers, vec!["User-Agent"]);
    }

    trait DescExt {
        fn desc_or_default(&self) -> &str;
    }
    impl DescExt for SurgeModule {
        fn desc_or_default(&self) -> &str {
            &self.description
        }
    }
}
