/// Persistent per-application resource & network usage history (TMOG App History view).
use crate::config::AppConfig;
use crate::types::current_timestamp_ms;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// Cumulative record for one application binary/name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppHistoryEntry {
    pub app_key: String,
    pub display_name: String,
    pub exe_path: String,
    /// Cumulative CPU time in seconds across sessions
    pub cpu_seconds: f64,
    /// Peak physical memory (RSS / Working Set) observed in bytes
    pub peak_memory_bytes: u64,
    /// Cumulative disk read bytes
    pub disk_read_bytes: u64,
    /// Cumulative disk written bytes
    pub disk_write_bytes: u64,
    /// Cumulative network bytes sent
    pub net_sent_bytes: u64,
    /// Cumulative network bytes received
    pub net_recv_bytes: u64,
    /// Unique remote IPs contacted (capped at 512 per app to bound file size)
    #[serde(default)]
    pub remote_ips: Vec<String>,
    /// Total observed distinct connections
    pub connections_seen: u64,
    /// First seen timestamp (Unix ms)
    pub first_seen_ms: u64,
    /// Last seen timestamp (Unix ms)
    pub last_seen_ms: u64,
    /// Cumulative active wall time observed (seconds)
    pub active_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AppHistoryFile {
    schema_version: u32,
    since_ms: u64,
    entries: Vec<AppHistoryEntry>,
}

/// In-memory accumulator backed by `app_history.json` in the config directory.
pub struct AppHistoryTracker {
    path: PathBuf,
    since_ms: u64,
    entries: HashMap<String, AppHistoryEntry>,
    remote_ip_sets: HashMap<String, HashSet<String>>,
    dirty: bool,
    last_save_ms: u64,
}

impl AppHistoryTracker {
    pub fn load_default() -> Self {
        let path = AppConfig::config_dir().join("app_history.json");
        Self::load_from(path)
    }

    pub fn load_from(path: PathBuf) -> Self {
        let now = current_timestamp_ms();
        let mut tracker = Self {
            path: path.clone(),
            since_ms: now,
            entries: HashMap::new(),
            remote_ip_sets: HashMap::new(),
            dirty: false,
            last_save_ms: now,
        };
        if let Ok(raw) = std::fs::read_to_string(&path) {
            match serde_json::from_str::<AppHistoryFile>(&raw) {
                Ok(file) => {
                    tracker.since_ms = if file.since_ms > 0 { file.since_ms } else { now };
                    for entry in file.entries {
                        let set: HashSet<String> = entry.remote_ips.iter().cloned().collect();
                        tracker.remote_ip_sets.insert(entry.app_key.clone(), set);
                        tracker.entries.insert(entry.app_key.clone(), entry);
                    }
                }
                Err(e) => {
                    tracing::warn!("[AppHistory] Failed to parse {:?}: {e}", path);
                    let bak = path.with_extension("json.corrupt.bak");
                    let _ = std::fs::copy(&path, &bak);
                }
            }
        }
        tracker
    }

    /// Record a telemetry delta tick for a running application.
    #[allow(clippy::too_many_arguments)]
    pub fn record_sample(
        &mut self,
        name: &str,
        exe_path: &str,
        cpu_delta_secs: f64,
        memory_bytes: u64,
        disk_read_delta: u64,
        disk_write_delta: u64,
        net_sent_delta: u64,
        net_recv_delta: u64,
        new_connections: u64,
        remote_ips: &[String],
        dt_secs: f64,
    ) {
        if name.is_empty() {
            return;
        }
        let now = current_timestamp_ms();
        let key = if !exe_path.is_empty() {
            exe_path.to_lowercase()
        } else {
            name.to_lowercase()
        };

        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| AppHistoryEntry {
                app_key: key.clone(),
                display_name: name.to_string(),
                exe_path: exe_path.to_string(),
                cpu_seconds: 0.0,
                peak_memory_bytes: 0,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_sent_bytes: 0,
                net_recv_bytes: 0,
                remote_ips: Vec::new(),
                connections_seen: 0,
                first_seen_ms: now,
                last_seen_ms: now,
                active_seconds: 0.0,
            });

        if cpu_delta_secs.is_finite() && cpu_delta_secs > 0.0 {
            entry.cpu_seconds += cpu_delta_secs;
        }
        entry.peak_memory_bytes = entry.peak_memory_bytes.max(memory_bytes);
        entry.disk_read_bytes = entry.disk_read_bytes.saturating_add(disk_read_delta);
        entry.disk_write_bytes = entry.disk_write_bytes.saturating_add(disk_write_delta);
        entry.net_sent_bytes = entry.net_sent_bytes.saturating_add(net_sent_delta);
        entry.net_recv_bytes = entry.net_recv_bytes.saturating_add(net_recv_delta);
        entry.connections_seen = entry.connections_seen.saturating_add(new_connections);
        if dt_secs.is_finite() && dt_secs > 0.0 {
            entry.active_seconds += dt_secs;
        }
        entry.last_seen_ms = now;
        if entry.exe_path.is_empty() && !exe_path.is_empty() {
            entry.exe_path = exe_path.to_string();
        }

        if !remote_ips.is_empty() {
            let ip_set = self.remote_ip_sets.entry(key).or_default();
            for ip in remote_ips {
                if ip_set.len() < 512 && ip_set.insert(ip.clone()) {
                    entry.remote_ips.push(ip.clone());
                }
            }
        }
        // Cap total tracked applications to prevent unbounded memory/JSON growth (e.g. temp build tools).
        const MAX_HISTORY_APPS: usize = 2048;
        if self.entries.len() > MAX_HISTORY_APPS {
            let drop_count = self.entries.len() - MAX_HISTORY_APPS;
            let mut by_age: Vec<(String, u64)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.last_seen_ms))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (old_k, _) in by_age.into_iter().take(drop_count) {
                self.entries.remove(&old_k);
                self.remote_ip_sets.remove(&old_k);
            }
        }
        self.dirty = true;
    }

    /// Snapshot sorted by total network + CPU significance.
    pub fn snapshot(&self) -> (u64, Vec<AppHistoryEntry>) {
        let mut list: Vec<AppHistoryEntry> = self.entries.values().cloned().collect();
        list.sort_by(|a, b| {
            let na = a.net_sent_bytes.saturating_add(a.net_recv_bytes);
            let nb = b.net_sent_bytes.saturating_add(b.net_recv_bytes);
            nb.cmp(&na).then_with(|| {
                b.cpu_seconds
                    .partial_cmp(&a.cpu_seconds)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        (self.since_ms, list)
    }

    /// Clear all historical records and persist immediately.
    pub fn reset(&mut self) {
        self.entries.clear();
        self.remote_ip_sets.clear();
        self.since_ms = current_timestamp_ms();
        self.dirty = true;
        let _ = self.save();
    }

    /// Periodically flush to disk (every 30s when dirty).
    pub fn maybe_autosave(&mut self) {
        let now = current_timestamp_ms();
        if self.dirty && now.saturating_sub(self.last_save_ms) >= 30_000 {
            let _ = self.save();
        }
    }

    pub fn save(&mut self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let file = AppHistoryFile {
            schema_version: 1,
            since_ms: self.since_ms,
            entries: self.entries.values().cloned().collect(),
        };
        let json = serde_json::to_string(&file)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &json)?;
        if std::fs::rename(&tmp, &self.path).is_err() {
            std::fs::write(&self.path, &json)?;
            let _ = std::fs::remove_file(&tmp);
        }
        self.dirty = false;
        self.last_save_ms = current_timestamp_ms();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_history_roundtrip_and_reset() {
        let p = std::env::temp_dir().join(format!(
            "rustytrace_history_{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut tracker = AppHistoryTracker::load_from(p.clone());
        tracker.record_sample(
            "firefox.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            1.5,
            512 * 1024 * 1024,
            1024,
            2048,
            4096,
            8192,
            2,
            &["1.1.1.1".to_string(), "140.82.121.4".to_string()],
            1.0,
        );
        tracker.save().unwrap();

        let mut loaded = AppHistoryTracker::load_from(p.clone());
        let (_, list) = loaded.snapshot();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].net_recv_bytes, 8192);
        assert_eq!(list[0].remote_ips.len(), 2);

        loaded.reset();
        assert!(loaded.snapshot().1.is_empty());
        let _ = std::fs::remove_file(&p);
    }
}
