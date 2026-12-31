use netprism_core::RewriteRule;
use regex::Regex;
use url::Url;

#[derive(Debug, Clone)]
pub enum UrlRewriteAction {
    Reject { rule_name: String },
    Redirect { status: u16, location: String, rule_name: String },
}

/// Distinguishes full Surge JavaScript scripts (`boa_engine`) from concise DSL statements.
pub fn is_js_script(script: &str) -> bool {
    let s = script.trim();
    s.contains("$done")
        || s.contains("$request")
        || s.contains("$response")
        || s.contains("JSON.parse")
        || s.starts_with("let ")
        || s.starts_with("const ")
        || s.starts_with("var ")
        || s.starts_with("function ")
}

#[derive(Debug, Clone)]
pub struct MapLocalResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
    pub rule_name: String,
}

#[derive(Debug, Clone)]
pub struct MapRemoteTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub rule_name: String,
}

pub struct RewriteEngine;

impl RewriteEngine {
    pub fn matching_rules<'a>(
        rules: &'a [RewriteRule],
        host: &str,
        path: &str,
    ) -> Vec<&'a RewriteRule> {
        let host_lower = host.to_ascii_lowercase();
        let path_lower = path.to_ascii_lowercase();

        rules
            .iter()
            .filter(|r| r.enabled)
            .filter(|r| {
                if let Some(pat) = r.url_regex.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty())
                {
                    let full_url = format!("{}{}", host, path);
                    if let Ok(re) = Regex::new(pat) {
                        if re.is_match(&full_url)
                            || re.is_match(&format!("https://{}", full_url))
                            || re.is_match(&format!("http://{}", full_url))
                        {
                            return true;
                        }
                    }
                    return false;
                }
                let host_ok = r.host_contains.is_empty()
                    || host_lower.contains(&r.host_contains.to_ascii_lowercase());
                let path_ok = r.path_contains.is_empty()
                    || path_lower.contains(&r.path_contains.to_ascii_lowercase());
                host_ok && path_ok
            })
            .collect()
    }

    pub fn find_matching_rule<'a>(
        rules: &'a [RewriteRule],
        host: &str,
        path: &str,
    ) -> Option<&'a RewriteRule> {
        Self::matching_rules(rules, host, path).into_iter().next()
    }

    pub fn apply_url_rewrite(rules: &[RewriteRule], full_url: &str) -> Option<UrlRewriteAction> {
        for r in rules.iter().filter(|r| r.enabled) {
            let Some(pat) = r.url_regex.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Ok(re) = Regex::new(pat) else {
                continue;
            };
            if !re.is_match(full_url) {
                continue;
            }
            if r.reject {
                return Some(UrlRewriteAction::Reject {
                    rule_name: r.name.clone(),
                });
            }
            if let Some(target) = r
                .url_redirect
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                let loc = re.replace(full_url, target).to_string();
                let status = r.url_redirect_status.unwrap_or(302);
                return Some(UrlRewriteAction::Redirect {
                    status,
                    location: loc,
                    rule_name: r.name.clone(),
                });
            }
        }
        None
    }

    pub fn apply_request_headers(
        rules: &[RewriteRule],
        host: &str,
        path: &str,
        headers: &mut Vec<(String, String)>,
    ) -> Option<String> {
        let mut names = Vec::new();
        for rule in Self::matching_rules(rules, host, path) {
            if rule.del_request_headers.is_empty() && rule.add_request_headers.is_empty() {
                continue;
            }
            for dk in &rule.del_request_headers {
                let dkt = dk.trim();
                if !dkt.is_empty() {
                    headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(dkt));
                }
            }
            for (k, v) in &rule.add_request_headers {
                upsert_header(headers, k, v);
            }
            names.push(rule.name.clone());
        }
        (!names.is_empty()).then(|| names.join(" + "))
    }

    pub fn apply_response_headers(
        rules: &[RewriteRule],
        host: &str,
        path: &str,
        headers: &mut Vec<(String, String)>,
    ) -> Option<String> {
        let mut names = Vec::new();
        for rule in Self::matching_rules(rules, host, path) {
            if rule.del_response_headers.is_empty() && rule.add_response_headers.is_empty() {
                continue;
            }
            for dk in &rule.del_response_headers {
                let dkt = dk.trim();
                if !dkt.is_empty() {
                    headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(dkt));
                }
            }
            for (k, v) in &rule.add_response_headers {
                upsert_header(headers, k, v);
            }
            names.push(rule.name.clone());
        }
        (!names.is_empty()).then(|| names.join(" + "))
    }

    pub fn map_local(rules: &[RewriteRule], host: &str, path: &str) -> Option<MapLocalResponse> {
        let rule = Self::matching_rules(rules, host, path).into_iter().find(|r| {
            r.map_local_status.is_some()
                || r.map_local_file
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
        })?;
        let status = rule.map_local_status.unwrap_or(200);
        let file_path_opt = rule
            .map_local_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (body, inferred_ct) = if let Some(fp) = file_path_opt {
            match std::fs::read(fp) {
                Ok(bytes) => {
                    let ext = std::path::Path::new(fp)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let ct = match ext.as_str() {
                        "json" => "application/json",
                        "html" | "htm" => "text/html; charset=utf-8",
                        "js" | "mjs" => "application/javascript",
                        "css" => "text/css",
                        "xml" => "application/xml",
                        "png" => "image/png",
                        "jpg" | "jpeg" => "image/jpeg",
                        "svg" => "image/svg+xml",
                        _ => "text/plain; charset=utf-8",
                    };
                    (bytes, Some(ct.to_string()))
                }
                Err(e) => (
                    format!("NetPrism Map-Local file error ({}): {}", fp, e).into_bytes(),
                    Some("text/plain; charset=utf-8".to_string()),
                ),
            }
        } else {
            (
                rule.map_local_body
                    .clone()
                    .unwrap_or_default()
                    .into_bytes(),
                None,
            )
        };

        let content_type = rule
            .map_local_content_type
            .clone()
            .filter(|s| !s.trim().is_empty() && file_path_opt.is_none())
            .or(inferred_ct)
            .unwrap_or_else(|| "application/json".into());

        Some(MapLocalResponse {
            status,
            content_type,
            body,
            extra_headers: rule.add_response_headers.clone(),
            rule_name: rule.name.clone(),
        })
    }

    /// Redirects matching request to another upstream URL (`Map Remote`).
    /// Preserves the original request path/query if target URL path is empty or `/`.
    pub fn map_remote(rules: &[RewriteRule], host: &str, path: &str) -> Option<MapRemoteTarget> {
        let rule = Self::matching_rules(rules, host, path)
            .into_iter()
            .find(|r| r.map_remote_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))?;
        let raw_target = rule.map_remote_url.as_deref()?.trim();
        let parsed = Url::parse(raw_target).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return None;
        }
        let target_host = parsed.host_str()?.to_string();
        let target_port = parsed
            .port()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let target_path = if parsed.path().is_empty() || parsed.path() == "/" {
            path.to_string()
        } else if let Some(q) = parsed.query() {
            format!("{}?{}", parsed.path(), q)
        } else {
            parsed.path().to_string()
        };

        Some(MapRemoteTarget {
            scheme,
            host: target_host,
            port: target_port,
            path: target_path,
            rule_name: rule.name.clone(),
        })
    }

    /// Performs literal UTF-8 find-and-replace across all matching rules sequentially.
    pub fn apply_body_replace(
        rules: &[RewriteRule],
        host: &str,
        path: &str,
        body: &[u8],
    ) -> Option<(Vec<u8>, String)> {
        let mut text = std::str::from_utf8(body).ok()?.to_string();
        let mut matched_names = Vec::new();
        for rule in Self::matching_rules(rules, host, path) {
            let Some(from) = rule.body_replace_from.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let to = rule.body_replace_to.as_deref().unwrap_or("");
            if text.contains(from) {
                text = text.replace(from, to);
                matched_names.push(rule.name.clone());
            }
        }
        (!matched_names.is_empty()).then(|| (text.into_bytes(), matched_names.join(" + ")))
    }

    /// Executes Surge-style lightweight rewrite script statements for the Request phase.
    /// Supported: `req.header("K","V")`, `req.del_header("K")`, `req.path("/new")`,
    /// `req.body("...")`, `req.replace("old","new")`.
    pub fn apply_request_script(
        rules: &[RewriteRule],
        host: &str,
        path: &str,
        req_path: &mut String,
        req_headers: &mut Vec<(String, String)>,
        req_body: &mut Vec<u8>,
    ) -> Option<String> {
        let mut matched_names = Vec::new();
        for rule in Self::matching_rules(rules, host, path) {
            let Some(script) = rule.script.as_deref().map(str::trim).filter(|s| !s.is_empty() && !is_js_script(s)) else {
                continue;
            };
            let mut modified = false;
            for stmt in split_script_statements(script) {
                if let Some(args) = strip_call(&stmt, "req.header") {
                    let parts = split_args(args);
                    if parts.len() == 2 {
                        if let (Some(k), Some(v)) = (unquote(&parts[0]), unquote(&parts[1])) {
                            upsert_header(req_headers, &k, &v);
                            modified = true;
                        }
                    }
                } else if let Some(args) = strip_call(&stmt, "req.del_header") {
                    if let Some(k) = unquote(args) {
                        req_headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(&k));
                        modified = true;
                    }
                } else if let Some(args) = strip_call(&stmt, "req.path") {
                    if let Some(p) = unquote(args) {
                        if !p.is_empty() {
                            *req_path = p;
                            modified = true;
                        }
                    }
                } else if let Some(args) = strip_call(&stmt, "req.body") {
                    if let Some(b) = unquote(args) {
                        *req_body = b.into_bytes();
                        modified = true;
                    }
                } else if let Some(args) = strip_call(&stmt, "req.replace") {
                    let parts = split_args(args);
                    if parts.len() == 2 {
                        if let (Some(from), Some(to)) = (unquote(&parts[0]), unquote(&parts[1])) {
                            if let Ok(text) = std::str::from_utf8(req_body) {
                                if text.contains(&from) {
                                    *req_body = text.replace(&from, &to).into_bytes();
                                    modified = true;
                                }
                            }
                        }
                    }
                }
            }
            if modified {
                matched_names.push(rule.name.clone());
            }
        }
        (!matched_names.is_empty()).then(|| matched_names.join(" + "))
    }

    /// Executes Surge-style lightweight rewrite script statements for the Response phase.
    /// Supported: `resp.header("K","V")`, `resp.del_header("K")`, `resp.status(201)`,
    /// `resp.body("...")`, `resp.replace("old","new")`, `resp.json_set("a.b", <json_or_str>)`.
    pub fn apply_response_script(
        rules: &[RewriteRule],
        host: &str,
        path: &str,
        status: &mut u16,
        resp_headers: &mut Vec<(String, String)>,
        resp_body: &mut Vec<u8>,
    ) -> Option<String> {
        let mut matched_names = Vec::new();
        for rule in Self::matching_rules(rules, host, path) {
            let Some(script) = rule.script.as_deref().map(str::trim).filter(|s| !s.is_empty() && !is_js_script(s)) else {
                continue;
            };
            let mut modified = false;
            for stmt in split_script_statements(script) {
                if let Some(args) = strip_call(&stmt, "resp.header") {
                    let parts = split_args(args);
                    if parts.len() == 2 {
                        if let (Some(k), Some(v)) = (unquote(&parts[0]), unquote(&parts[1])) {
                            upsert_header(resp_headers, &k, &v);
                            modified = true;
                        }
                    }
                } else if let Some(args) = strip_call(&stmt, "resp.del_header") {
                    if let Some(k) = unquote(args) {
                        resp_headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(&k));
                        modified = true;
                    }
                } else if let Some(args) = strip_call(&stmt, "resp.status") {
                    if let Ok(code) = args.trim().parse::<u16>() {
                        if (100..=599).contains(&code) {
                            *status = code;
                            modified = true;
                        }
                    }
                } else if let Some(args) = strip_call(&stmt, "resp.body") {
                    if let Some(b) = unquote(args) {
                        *resp_body = b.into_bytes();
                        modified = true;
                    }
                } else if let Some(args) = strip_call(&stmt, "resp.replace") {
                    let parts = split_args(args);
                    if parts.len() == 2 {
                        if let (Some(from), Some(to)) = (unquote(&parts[0]), unquote(&parts[1])) {
                            if let Ok(text) = std::str::from_utf8(resp_body) {
                                if text.contains(&from) {
                                    *resp_body = text.replace(&from, &to).into_bytes();
                                    modified = true;
                                }
                            }
                        }
                    }
                } else if let Some(args) = strip_call(&stmt, "resp.json_set") {
                    let parts = split_args(args);
                    if parts.len() == 2 {
                        if let Some(dot_path) = unquote(&parts[0]) {
                            let raw_val = parts[1].trim();
                            let json_val = serde_json::from_str::<serde_json::Value>(raw_val)
                                .unwrap_or_else(|_| {
                                    serde_json::Value::String(
                                        unquote(raw_val).unwrap_or_else(|| raw_val.to_string()),
                                    )
                                });
                            if let Ok(mut root) =
                                serde_json::from_slice::<serde_json::Value>(resp_body)
                            {
                                set_json_path(&mut root, &dot_path, json_val);
                                if let Ok(serialized) = serde_json::to_vec(&root) {
                                    *resp_body = serialized;
                                    modified = true;
                                }
                            }
                        }
                    }
                }
            }
            if modified {
                matched_names.push(rule.name.clone());
            }
        }
        (!matched_names.is_empty()).then(|| matched_names.join(" + "))
    }
}

fn split_script_statements(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in script.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with("//") {
            continue;
        }
        let mut cur = String::new();
        let mut in_quote: Option<char> = None;
        let mut escape = false;
        for ch in stripped.chars() {
            if escape {
                cur.push(ch);
                escape = false;
                continue;
            }
            if ch == '\\' && in_quote.is_some() {
                cur.push(ch);
                escape = true;
                continue;
            }
            if let Some(q) = in_quote {
                cur.push(ch);
                if ch == q {
                    in_quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                cur.push(ch);
                in_quote = Some(ch);
            } else if ch == ';' {
                let s = cur.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        let s = cur.trim();
        if !s.is_empty() {
            out.push(s.to_string());
        }
    }
    out
}

fn strip_call<'a>(stmt: &'a str, fn_name: &str) -> Option<&'a str> {
    let rest = stmt.trim().strip_prefix(fn_name)?.trim_start();
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner)
}

fn split_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escape = false;
    for ch in args.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && in_quote.is_some() {
            cur.push(ch);
            escape = true;
            continue;
        }
        if let Some(q) = in_quote {
            cur.push(ch);
            if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            cur.push(ch);
            in_quote = Some(ch);
        } else if ch == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let last = cur.trim();
    if !last.is_empty() {
        out.push(last.to_string());
    }
    out
}

fn unquote(raw: &str) -> Option<String> {
    let s = raw.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\'') => out.push('\''),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        Some(out)
    } else {
        None
    }
}

fn set_json_path(root: &mut serde_json::Value, path: &str, value: serde_json::Value) {
    let keys: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if keys.is_empty() {
        return;
    }
    let mut cur = root;
    for key in &keys[..keys.len() - 1] {
        if !cur.is_object() {
            *cur = serde_json::Value::Object(serde_json::Map::new());
        }
        let map = cur.as_object_mut().unwrap();
        cur = map
            .entry((*key).to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    }
    if !cur.is_object() {
        *cur = serde_json::Value::Object(serde_json::Map::new());
    }
    if let Some(map) = cur.as_object_mut() {
        map.insert(keys[keys.len() - 1].to_string(), value);
    }
}

fn upsert_header(headers: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
    {
        *existing = value.to_string();
    } else {
        headers.push((key.to_string(), value.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_header_rewrite_and_map_local() {
        let rules = vec![
            RewriteRule {
                id: "1".into(),
                name: "Debug Header".into(),
                enabled: true,
                host_contains: "api.local".into(),
                path_contains: String::new(),
                add_request_headers: vec![("X-Debug".into(), "yes".into())],
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Resp".into(), "ok".into())],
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
                id: "2".into(),
                name: "Mock Config".into(),
                enabled: true,
                host_contains: String::new(),
                path_contains: "/mock/config".into(),
                add_request_headers: vec![],
                del_request_headers: Vec::new(),
                add_response_headers: vec![("X-Mock".into(), "1".into())],
                del_response_headers: Vec::new(),
                map_local_status: Some(200),
                map_local_body: Some("{\"mock\":true}".into()),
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

        let mut req_h = vec![("Host".into(), "api.local".into())];
        let matched =
            RewriteEngine::apply_request_headers(&rules, "api.local", "/v1/user", &mut req_h);
        assert_eq!(matched.as_deref(), Some("Debug Header"));
        assert!(req_h.iter().any(|(k, v)| k == "X-Debug" && v == "yes"));

        let mapped = RewriteEngine::map_local(&rules, "any.host", "/mock/config").unwrap();
        assert_eq!(mapped.status, 200);
        assert_eq!(String::from_utf8(mapped.body).unwrap(), "{\"mock\":true}");
    }

    #[test]
    fn applies_map_remote_and_body_replace() {
        let rules = vec![
            RewriteRule {
                id: "mr".into(),
                name: "To Staging".into(),
                enabled: true,
                host_contains: "prod.example.com".into(),
                path_contains: "/v1/".into(),
                add_request_headers: vec![],
                del_request_headers: Vec::new(),
                add_response_headers: vec![],
                del_response_headers: Vec::new(),
                map_local_status: None,
                map_local_body: None,
                map_local_content_type: None,
                map_local_file: None,
                map_remote_url: Some("http://127.0.0.1:8080/v2/staging".into()),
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
                id: "br".into(),
                name: "Replace Env".into(),
                enabled: true,
                host_contains: "api.example.com".into(),
                path_contains: String::new(),
                add_request_headers: vec![],
                del_request_headers: Vec::new(),
                add_response_headers: vec![],
                del_response_headers: Vec::new(),
                map_local_status: None,
                map_local_body: None,
                map_local_content_type: None,
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: Some("\"vip\":false".into()),
                body_replace_to: Some("\"vip\":true".into()),
                script: None,
                script_url: None,
            url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
        ];

        let target = RewriteEngine::map_remote(&rules, "prod.example.com", "/v1/info").unwrap();
        assert_eq!(target.scheme, "http");
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8080);
        assert_eq!(target.path, "/v2/staging");

        let (replaced, rule_name) = RewriteEngine::apply_body_replace(
            &rules,
            "api.example.com",
            "/me",
            br#"{"vip":false,"name":"alice"}"#,
        )
        .unwrap();
        assert_eq!(rule_name, "Replace Env");
        assert_eq!(
            String::from_utf8(replaced).unwrap(),
            r#"{"vip":true,"name":"alice"}"#
        );
    }

    #[test]
    fn executes_request_and_response_rewrite_scripts() {
        let rules = vec![RewriteRule {
            id: "sc".into(),
            name: "Script Rule".into(),
            enabled: true,
            host_contains: "api.test".into(),
            path_contains: "/profile".into(),
            add_request_headers: vec![],
            del_request_headers: Vec::new(),
            add_response_headers: vec![],
            del_response_headers: Vec::new(),
            map_local_status: None,
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: None,
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: Some(
                r#"
                // request mutations
                req.header("X-Req-Script", "on");
                req.path("/v2/profile");
                // response mutations
                resp.status(201);
                resp.header("X-Resp-Script", "yes");
                resp.json_set("user.vip", true);
                resp.json_set("tier", "pro");
                "#
                .into(),
            ),
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }];

        let mut req_path = "/profile".to_string();
        let mut req_headers = vec![];
        let mut req_body = b"old".to_vec();
        let matched = RewriteEngine::apply_request_script(
            &rules,
            "api.test",
            "/profile",
            &mut req_path,
            &mut req_headers,
            &mut req_body,
        );
        assert_eq!(matched.as_deref(), Some("Script Rule"));
        assert_eq!(req_path, "/v2/profile");
        assert!(req_headers.iter().any(|(k, v)| k == "X-Req-Script" && v == "on"));

        let mut status = 200u16;
        let mut resp_headers = vec![];
        let mut resp_body = br#"{"user":{"vip":false},"tier":"free"}"#.to_vec();
        let matched_r = RewriteEngine::apply_response_script(
            &rules,
            "api.test",
            "/profile",
            &mut status,
            &mut resp_headers,
            &mut resp_body,
        );
        assert_eq!(matched_r.as_deref(), Some("Script Rule"));
        assert_eq!(status, 201);
        assert!(resp_headers.iter().any(|(k, v)| k == "X-Resp-Script" && v == "yes"));
        let parsed: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
        assert_eq!(parsed["user"]["vip"], true);
        assert_eq!(parsed["tier"], "pro");
    }

    #[test]
    fn chains_multiple_matching_rules_without_shadowing() {
        let rules = vec![
            RewriteRule {
                id: "h".into(),
                name: "Headers".into(),
                enabled: true,
                host_contains: "api.chain.test".into(),
                path_contains: String::new(),
                add_request_headers: vec![("X-Chain".into(), "1".into())],
                del_request_headers: vec!["X-Remove".into()],
                add_response_headers: vec![("X-Resp-Chain".into(), "yes".into())],
                del_response_headers: vec!["X-Powered-By".into()],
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
                id: "br".into(),
                name: "Body".into(),
                enabled: true,
                host_contains: "api.chain.test".into(),
                path_contains: "/v1/".into(),
                add_request_headers: vec![],
                del_request_headers: vec![],
                add_response_headers: vec![],
                del_response_headers: vec![],
                map_local_status: None,
                map_local_body: None,
                map_local_content_type: None,
                map_local_file: None,
                map_remote_url: None,
                body_replace_from: Some("false".into()),
                body_replace_to: Some("true".into()),
                script: None,
                script_url: None,
                url_regex: None,
                url_redirect: None,
                url_redirect_status: None,
                reject: false,
            },
            RewriteRule {
                id: "ml".into(),
                name: "Mock".into(),
                enabled: true,
                host_contains: "api.chain.test".into(),
                path_contains: "/v1/mock".into(),
                add_request_headers: vec![],
                del_request_headers: vec![],
                add_response_headers: vec![],
                del_response_headers: vec![],
                map_local_status: Some(200),
                map_local_body: Some(r#"{"ok":true}"#.into()),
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

        let mut req_h = vec![("X-Remove".into(), "bye".into())];
        let _ = RewriteEngine::apply_request_headers(&rules, "api.chain.test", "/v1/mock", &mut req_h);
        assert!(req_h.iter().any(|(k, v)| k == "X-Chain" && v == "1"));
        assert!(!req_h.iter().any(|(k, _)| k == "X-Remove"));

        let mut resp_h = vec![("X-Powered-By".into(), "PHP".into())];
        let _ = RewriteEngine::apply_response_headers(&rules, "api.chain.test", "/v1/mock", &mut resp_h);
        assert!(resp_h.iter().any(|(k, v)| k == "X-Resp-Chain" && v == "yes"));
        assert!(!resp_h.iter().any(|(k, _)| k == "X-Powered-By"));

        let (body, name) = RewriteEngine::apply_body_replace(&rules, "api.chain.test", "/v1/info", br#"{"vip":false}"#).unwrap();
        assert_eq!(name, "Body");
        assert_eq!(String::from_utf8(body).unwrap(), r#"{"vip":true}"#);

        let ml = RewriteEngine::map_local(&rules, "api.chain.test", "/v1/mock").unwrap();
        assert_eq!(ml.rule_name, "Mock");
        assert_eq!(ml.status, 200);
    }

    #[test]
    fn map_local_reads_live_disk_file_and_infers_content_type() {
        let path = std::env::temp_dir().join(format!("np-maplocal-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"v":1}"#).unwrap();
        let rules = vec![RewriteRule {
            id: "mlf-1".into(),
            name: "Disk Map Local".into(),
            enabled: true,
            host_contains: "api.local".into(),
            path_contains: "/cfg".into(),
            add_request_headers: vec![],
            del_request_headers: vec![],
            add_response_headers: vec![],
            del_response_headers: vec![],
            map_local_status: Some(200),
            map_local_body: None,
            map_local_content_type: None,
            map_local_file: Some(path.display().to_string()),
            map_remote_url: None,
            body_replace_from: None,
            body_replace_to: None,
            script: None,
            script_url: None,
            url_regex: None,
            url_redirect: None,
            url_redirect_status: None,
            reject: false,
        }];
        let r1 = RewriteEngine::map_local(&rules, "api.local", "/cfg").unwrap();
        assert_eq!(r1.content_type, "application/json");
        assert_eq!(r1.body, br#"{"v":1}"#);

        std::fs::write(&path, r#"{"v":2}"#).unwrap();
        let r2 = RewriteEngine::map_local(&rules, "api.local", "/cfg").unwrap();
        assert_eq!(r2.body, br#"{"v":2}"#);
        let _ = std::fs::remove_file(&path);
    }
}
