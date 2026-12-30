use netprism_core::BreakpointRule;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointPhase {
    Request,
    Response,
}

impl BreakpointPhase {
    pub fn label(&self) -> &'static str {
        match self {
            BreakpointPhase::Request => "REQUEST",
            BreakpointPhase::Response => "RESPONSE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingBreakpoint {
    pub id: u64,
    pub phase: BreakpointPhase,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body_preview: String,
    pub rule_name: String,
}

#[derive(Debug, Clone)]
pub enum BreakpointAction {
    Continue,
    ModifyRequest {
        path: String,
        extra_headers: Vec<(String, String)>,
        body: Option<String>,
    },
    ModifyResponse { status: u16, body: String },
    Abort403,
}

struct PausedEntry {
    meta: PendingBreakpoint,
    tx: oneshot::Sender<BreakpointAction>,
}

/// Thread-safe coordinator for paused HTTP/HTTPS requests waiting on user intervention.
pub struct BreakpointHub {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, PausedEntry>>,
}

impl Default for BreakpointHub {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakpointHub {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn match_request_rule<'a>(
        rules: &'a [BreakpointRule],
        host: &str,
        path: &str,
    ) -> Option<&'a BreakpointRule> {
        let host_l = host.to_ascii_lowercase();
        let path_l = path.to_ascii_lowercase();
        rules
            .iter()
            .filter(|r| r.enabled && r.break_request)
            .find(|r| {
                let host_ok = r.host_contains.is_empty()
                    || host_l.contains(&r.host_contains.to_ascii_lowercase());
                let path_ok = r.path_contains.is_empty()
                    || path_l.contains(&r.path_contains.to_ascii_lowercase());
                host_ok && path_ok
            })
    }

    pub fn match_response_rule<'a>(
        rules: &'a [BreakpointRule],
        host: &str,
        path: &str,
    ) -> Option<&'a BreakpointRule> {
        let host_l = host.to_ascii_lowercase();
        let path_l = path.to_ascii_lowercase();
        rules
            .iter()
            .filter(|r| r.enabled && r.break_response)
            .find(|r| {
                let host_ok = r.host_contains.is_empty()
                    || host_l.contains(&r.host_contains.to_ascii_lowercase());
                let path_ok = r.path_contains.is_empty()
                    || path_l.contains(&r.path_contains.to_ascii_lowercase());
                host_ok && path_ok
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pause(
        &self,
        phase: BreakpointPhase,
        method: String,
        scheme: String,
        host: String,
        path: String,
        status: Option<u16>,
        headers: Vec<(String, String)>,
        body_preview: String,
        rule_name: String,
    ) -> (u64, oneshot::Receiver<BreakpointAction>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let meta = PendingBreakpoint {
            id,
            phase,
            method,
            scheme,
            host,
            path,
            status,
            headers,
            body_preview,
            rule_name,
        };
        if let Ok(mut guard) = self.pending.lock() {
            guard.insert(id, PausedEntry { meta, tx });
        }
        (id, rx)
    }

    pub fn list_pending(&self) -> Vec<PendingBreakpoint> {
        let mut items: Vec<PendingBreakpoint> = self
            .pending
            .lock()
            .map(|g| g.values().map(|e| e.meta.clone()).collect())
            .unwrap_or_default();
        items.sort_by_key(|p| p.id);
        items
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn resolve(&self, id: u64, action: BreakpointAction) -> bool {
        let entry = self.pending.lock().ok().and_then(|mut g| g.remove(&id));
        if let Some(paused) = entry {
            let _ = paused.tx.send(action);
            true
        } else {
            false
        }
    }

    pub fn remove_timeout(&self, id: u64) {
        if let Ok(mut g) = self.pending.lock() {
            g.remove(&id);
        }
    }

    pub fn abort_all(&self) {
        if let Ok(mut g) = self.pending.lock() {
            for (_, entry) in g.drain() {
                let _ = entry.tx.send(BreakpointAction::Continue);
            }
        }
    }
}
