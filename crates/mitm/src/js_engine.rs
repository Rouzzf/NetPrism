use anyhow::{Result, bail};
use boa_engine::{Context, Source};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsRequestInput {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsResponseInput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, Default)]
pub struct JsOutcome {
    pub status: Option<u16>,
    pub url: Option<String>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<String>,
    pub short_circuit_response: Option<(u16, Vec<(String, String)>, String)>,
    pub logs: Vec<String>,
    pub notifications: Vec<(String, String, String)>,
}

#[derive(Debug, Deserialize)]
struct RawEnvelope {
    done: Option<RawDone>,
    #[serde(default)]
    logs: Vec<String>,
    #[serde(default)]
    notifications: Vec<Vec<String>>,
    #[serde(default)]
    kv: HashMap<String, String>,
    #[serde(default)]
    kv_dirty: bool,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawDone {
    status: Option<u16>,
    url: Option<String>,
    headers: Option<HashMap<String, serde_json::Value>>,
    body: Option<serde_json::Value>,
    response: Option<RawShortCircuit>,
}

#[derive(Debug, Deserialize)]
struct RawShortCircuit {
    status: Option<u16>,
    headers: Option<HashMap<String, serde_json::Value>>,
    body: Option<serde_json::Value>,
}

/// Runs a Surge-compatible JS snippet during the HTTP request phase with `$persistentStore` & `$notification`.
pub fn run_surge_js_request(script: &str, req: &JsRequestInput) -> Result<JsOutcome> {
    run_surge_js_request_with_kv(script, req, None)
}

pub fn run_surge_js_request_with_kv(
    script: &str,
    req: &JsRequestInput,
    kv_path: Option<&Path>,
) -> Result<JsOutcome> {
    let prelude = format!("const $request = {};\n", build_req_json(req));
    eval_surge_js(&prelude, script, kv_path)
}

/// Runs a Surge-compatible JS snippet during the HTTP response phase with `$persistentStore` & `$notification`.
pub fn run_surge_js_response(
    script: &str,
    req: &JsRequestInput,
    resp: &JsResponseInput,
) -> Result<JsOutcome> {
    run_surge_js_response_with_kv(script, req, resp, None)
}

pub fn run_surge_js_response_with_kv(
    script: &str,
    req: &JsRequestInput,
    resp: &JsResponseInput,
    kv_path: Option<&Path>,
) -> Result<JsOutcome> {
    let prelude = format!(
        "const $request = {};\nconst $response = {};\n",
        build_req_json(req),
        build_resp_json(resp)
    );
    eval_surge_js(&prelude, script, kv_path)
}

/// Runs a standalone Surge Cron / Utility JavaScript snippet with `$persistentStore` & `$notification`.
pub fn run_surge_js_cron(script: &str, kv_path: Option<&Path>) -> Result<JsOutcome> {
    eval_surge_js("", script, kv_path)
}

/// Applies a Clash Verge-style JS profile override script (`function transform(config)`
/// or `function main(config)`) onto a compiled sing-box JSON string via `boa_engine`.
pub fn apply_profile_override_script(
    compiled_json: &str,
    script: &str,
) -> std::result::Result<String, String> {
    let mut context = Context::default();
    context
        .runtime_limits_mut()
        .set_loop_iteration_limit(200_000);
    context.runtime_limits_mut().set_recursion_limit(128);

    let cfg_literal = serde_json::to_string(compiled_json).map_err(|e| e.to_string())?;
    let wrapped = format!(
        r#"(function() {{
  let __cfg = JSON.parse({cfg_literal});
  {script}
  if (typeof transform === "function") {{
    const __res = transform(__cfg);
    if (__res && typeof __res === "object") {{ __cfg = __res; }}
  }} else if (typeof main === "function") {{
    const __res = main(__cfg);
    if (__res && typeof __res === "object") {{ __cfg = __res; }}
  }}
  return JSON.stringify(__cfg, null, 2);
}})()"#
    );

    let val = context
        .eval(Source::from_bytes(wrapped.as_bytes()))
        .map_err(|e| format!("JS 执行失败: {}", e))?;
    let out = val
        .as_string()
        .map(|s| s.to_std_string_escaped())
        .ok_or_else(|| "覆写脚本未返回有效的 JSON 对象".to_string())?;
    let parsed: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| format!("覆写结果 JSON 解析失败: {}", e))?;
    if !parsed.is_object() {
        return Err("覆写脚本返回结果必须是 JSON 对象".into());
    }
    Ok(out)
}

fn load_kv(path: Option<&Path>) -> HashMap<String, String> {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_kv(path: &Path, kv: &HashMap<String, String>) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(kv) {
        let _ = std::fs::write(path, json);
    }
}

fn build_req_json(req: &JsRequestInput) -> String {
    let headers: HashMap<&str, &str> = req
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    serde_json::json!({
        "url": req.url,
        "method": req.method,
        "headers": headers,
        "body": req.body,
    })
    .to_string()
}

fn build_resp_json(resp: &JsResponseInput) -> String {
    let headers: HashMap<&str, &str> = resp
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    serde_json::json!({
        "status": resp.status,
        "statusCode": resp.status,
        "headers": headers,
        "body": resp.body,
    })
    .to_string()
}

fn eval_surge_js(prelude: &str, script: &str, kv_path: Option<&Path>) -> Result<JsOutcome> {
    let initial_kv = load_kv(kv_path);
    let kv_json = serde_json::to_string(&initial_kv).unwrap_or_else(|_| "{}".into());

    let mut context = Context::default();
    context
        .runtime_limits_mut()
        .set_loop_iteration_limit(100_000);
    context.runtime_limits_mut().set_recursion_limit(128);

    let full_source = format!(
        r#"
(function() {{
  {prelude}
  let __np_logs = [];
  let __np_notifs = [];
  let __np_kv = {kv_json};
  let __np_kv_dirty = false;
  let __np_done = null;
  let __np_err = null;
  const console = {{
    log: (...a) => __np_logs.push(a.map(x => typeof x === 'object' ? JSON.stringify(x) : String(x)).join(' ')),
    warn: (...a) => __np_logs.push(a.map(x => typeof x === 'object' ? JSON.stringify(x) : String(x)).join(' ')),
    error: (...a) => __np_logs.push(a.map(x => typeof x === 'object' ? JSON.stringify(x) : String(x)).join(' ')),
  }};
  const $persistentStore = {{
    read: (k) => (Object.prototype.hasOwnProperty.call(__np_kv, String(k)) ? __np_kv[String(k)] : null),
    write: (v, k) => {{
      if (v === null || v === undefined) {{ delete __np_kv[String(k)]; }}
      else {{ __np_kv[String(k)] = String(v); }}
      __np_kv_dirty = true;
      return true;
    }},
  }};
  const $notification = {{
    post: (title, subtitle, body) => {{
      __np_notifs.push([String(title || ''), String(subtitle || ''), String(body || '')]);
    }},
  }};
  function $done(v) {{ __np_done = (v === undefined ? {{}} : v); }}
  try {{
    {script}
  }} catch (e) {{
    __np_err = String(e);
  }}
  return JSON.stringify({{
    done: __np_done,
    logs: __np_logs,
    notifications: __np_notifs,
    kv: __np_kv,
    kv_dirty: __np_kv_dirty,
    error: __np_err
  }});
}})()
"#
    );

    let val = context
        .eval(Source::from_bytes(&full_source))
        .map_err(|e| anyhow::anyhow!("JS 执行失败: {}", e))?;
    let json_str = val
        .as_string()
        .map(|s| s.to_std_string_escaped())
        .unwrap_or_else(|| "{}".into());

    let env: RawEnvelope = serde_json::from_str(&json_str)?;
    if let Some(err) = env.error {
        bail!("Surge JS 错误: {}", err);
    }

    if env.kv_dirty {
        if let Some(p) = kv_path {
            save_kv(p, &env.kv);
        }
    }

    let notifications = env
        .notifications
        .into_iter()
        .map(|arr| {
            (
                arr.first().cloned().unwrap_or_default(),
                arr.get(1).cloned().unwrap_or_default(),
                arr.get(2).cloned().unwrap_or_default(),
            )
        })
        .collect();

    let mut outcome = JsOutcome {
        logs: env.logs,
        notifications,
        ..Default::default()
    };

    if let Some(done) = env.done {
        outcome.status = done.status;
        outcome.url = done.url;
        outcome.headers = done.headers.map(map_to_vec);
        outcome.body = done.body.map(value_to_string);
        if let Some(sc) = done.response {
            let st = sc.status.unwrap_or(200);
            let hdrs = sc.headers.map(map_to_vec).unwrap_or_default();
            let body = sc.body.map(value_to_string).unwrap_or_default();
            outcome.short_circuit_response = Some((st, hdrs, body));
        }
    }

    Ok(outcome)
}

fn map_to_vec(map: HashMap<String, serde_json::Value>) -> Vec<(String, String)> {
    map.into_iter()
        .map(|(k, v)| (k, value_to_string(v)))
        .collect()
}

fn value_to_string(v: serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_real_surge_js_response_and_request_scripts() {
        let req = JsRequestInput {
            url: "https://api.example.com/v1/user".into(),
            method: "GET".into(),
            headers: vec![("User-Agent".into(), "NetPrism".into())],
            body: String::new(),
        };
        let resp = JsResponseInput {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"{"user":{"vip":false},"tier":"free"}"#.into(),
        };

        let out = run_surge_js_response(
            r#"
            let obj = JSON.parse($response.body);
            obj.user.vip = true;
            obj.tier = "surge-pro";
            console.log("mutated", obj.tier);
            $done({ status: 201, headers: { "X-Surge-JS": "yes" }, body: JSON.stringify(obj) });
            "#,
            &req,
            &resp,
        )
        .unwrap();

        assert_eq!(out.status, Some(201));
        assert!(out
            .headers
            .as_ref()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "X-Surge-JS" && v == "yes"));
        let parsed: serde_json::Value = serde_json::from_str(out.body.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["user"]["vip"], true);
        assert_eq!(parsed["tier"], "surge-pro");
        assert_eq!(out.logs, vec!["mutated surge-pro"]);

        let sc_out = run_surge_js_request(
            r#"$done({ response: { status: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mock: "js" }) } });"#,
            &req,
        )
        .unwrap();
        let (st, _, b) = sc_out.short_circuit_response.unwrap();
        assert_eq!(st, 200);
        assert!(b.contains("js"));
    }

    #[test]
    fn persists_kv_store_and_posts_notifications_in_cron_js() {
        let kv_file = std::env::temp_dir().join(format!(
            "netprism-js-kv-{}.json",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let script = r#"
            const n = Number($persistentStore.read("counter") || "0") + 1;
            $persistentStore.write(String(n), "counter");
            $notification.post("NetPrism", "Cron", "count=" + n);
            console.log("count=" + n);
            $done();
        "#;
        let out1 = run_surge_js_cron(script, Some(&kv_file)).unwrap();
        assert_eq!(out1.logs, vec!["count=1"]);
        assert_eq!(out1.notifications[0].0, "NetPrism");
        assert_eq!(out1.notifications[0].2, "count=1");

        let out2 = run_surge_js_cron(script, Some(&kv_file)).unwrap();
        assert_eq!(out2.logs, vec!["count=2"]);
        let _ = std::fs::remove_file(&kv_file);
    }

    #[test]
    fn applies_profile_override_script_and_reports_errors() {
        let base = r#"{"log":{"level":"info"},"route":{"rules":[]}}"#;
        let script = r#"
            function transform(config) {
                config.log.level = "debug";
                config.route.rules.push({ domain_suffix: ["override.test"], outbound: "DIRECT" });
                return config;
            }
        "#;
        let out = apply_profile_override_script(base, script).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["log"]["level"], "debug");
        assert_eq!(
            parsed["route"]["rules"][0]["domain_suffix"][0],
            "override.test"
        );

        let main_script = r#"function main(cfg) { cfg.log.level = "warn"; return cfg; }"#;
        let out_main = apply_profile_override_script(base, main_script).unwrap();
        assert!(out_main.contains("\"warn\""));

        let err = apply_profile_override_script(base, "function transform(c) { syntax error !!!");
        assert!(err.is_err());
    }
}
