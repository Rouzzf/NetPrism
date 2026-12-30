use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn label(&self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_ms: i64,
    pub source: String,
    pub level: LogLevel,
    pub message: String,
}

/// Thread-safe bounded ring buffer capturing `sing-box`, `MITM`, and `System` logs.
pub struct LogHub {
    max_entries: usize,
    next_id: AtomicU64,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new(1000)
    }
}

impl LogHub {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(50),
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    pub fn push(&self, source: impl Into<String>, level: LogLevel, message: impl Into<String>) {
        let entry = LogEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            source: source.into(),
            level,
            message: message.into(),
        };
        if let Ok(mut guard) = self.entries.lock() {
            while guard.len() >= self.max_entries {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.entries.lock() {
            g.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_orders_logs_newest_first() {
        let hub = LogHub::new(50);
        for i in 0..60 {
            hub.push("sing-box", LogLevel::Info, format!("line {}", i));
        }
        assert_eq!(hub.len(), 50);
        let list = hub.entries();
        assert_eq!(list[0].message, "line 59");
        assert_eq!(list[49].message, "line 10");
        hub.clear();
        assert!(hub.is_empty());
    }
}
