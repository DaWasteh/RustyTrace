/// Cross-platform compatibility facade wrapping `crate::platform::create_firewall_driver()`
/// and `crate::platform::create_net_monitor()` so legacy callers stay green on every OS.
use crate::core::firewall::InstalledRuleHandle;
use crate::core::rule_engine::AccessRule;
use crate::error::WfpError;
use crate::platform::{FirewallDriver, NetMonitorDriver};
use crate::types::{RuleAction, RuleDirection};
use crate::wfp::flows::FlowData;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Process name lookup cache.
#[derive(Debug, Default)]
pub struct ProcessNameCache {
    cache: RwLock<HashMap<u32, String>>,
}

impl ProcessNameCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_resolve(&self, pid: u32) -> String {
        if let Ok(r) = self.cache.read() {
            if let Some(name) = r.get(&pid) {
                return name.clone();
            }
        }
        let name = crate::core::resolve_process_name(pid);
        if let Ok(mut w) = self.cache.write() {
            w.insert(pid, name.clone());
        }
        name
    }

    pub fn refresh(&self) {
        if let Ok(mut w) = self.cache.write() {
            w.clear();
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilterInfo {
    pub filter_id: u32,
    pub process_path: String,
    pub action: RuleAction,
    pub direction: RuleDirection,
}

/// Thin compatibility wrapper around the real cross-platform firewall & monitor drivers.
pub struct WFPBackend {
    driver: Box<dyn FirewallDriver>,
    monitor: std::sync::Mutex<Box<dyn NetMonitorDriver>>,
    handles: HashMap<u32, InstalledRuleHandle>,
    active_filters: Vec<FilterInfo>,
    filter_counter: AtomicU64,
    flow_counter: AtomicU64,
    initialized: bool,
    process_cache: ProcessNameCache,
}

impl WFPBackend {
    pub fn new() -> Result<Self, WfpError> {
        Ok(Self {
            driver: crate::platform::create_firewall_driver(),
            monitor: std::sync::Mutex::new(crate::platform::create_net_monitor()),
            handles: HashMap::new(),
            active_filters: Vec::new(),
            filter_counter: AtomicU64::new(1),
            flow_counter: AtomicU64::new(0),
            initialized: false,
            process_cache: ProcessNameCache::new(),
        })
    }

    pub fn initialize(&mut self) -> Result<(), WfpError> {
        self.driver.initialize().map_err(WfpError::InitFailed)?;
        self.initialized = true;
        Ok(())
    }

    pub fn create_filter(
        &mut self,
        process_path: &str,
        action: RuleAction,
    ) -> Result<u32, WfpError> {
        let sum = self.driver.summary();
        if !sum.elevated {
            return Err(WfpError::AdminRequired);
        }
        if !sum.available {
            return Err(WfpError::NotAvailable);
        }
        let id = self.filter_counter.fetch_add(1, Ordering::Relaxed) as u32;
        let rule = AccessRule::new(id, process_path, action);
        let handle = self
            .driver
            .apply_rule(&rule, &[])
            .map_err(WfpError::FilterCreateFailed)?;
        self.handles.insert(id, handle);
        self.active_filters.push(FilterInfo {
            filter_id: id,
            process_path: process_path.to_string(),
            action,
            direction: RuleDirection::Both,
        });
        Ok(id)
    }

    pub fn remove_filter(&mut self, filter_id: u32) -> Result<(), WfpError> {
        if let Some(h) = self.handles.remove(&filter_id) {
            self.driver
                .remove_rule(filter_id, &h)
                .map_err(WfpError::FilterRemoveFailed)?;
        }
        self.active_filters.retain(|f| f.filter_id != filter_id);
        Ok(())
    }

    pub fn get_active_filters(&self) -> Vec<FilterInfo> {
        self.active_filters.clone()
    }

    pub fn update_rules(&self, _rules: Vec<AccessRule>) {}

    pub fn refresh_process_cache(&self) {
        self.process_cache.refresh();
    }

    pub fn get_process_name(&self, pid: u32) -> String {
        self.process_cache.get_or_resolve(pid)
    }

    pub fn get_flows(&self) -> Vec<FlowData> {
        let raw = self.monitor.lock().unwrap().poll_connections();
        let now = chrono::Utc::now();
        raw.into_iter()
            .filter(|c| c.remote_port != 0)
            .map(|c| {
                let fid = self.flow_counter.fetch_add(1, Ordering::Relaxed);
                FlowData {
                    flow_id: fid,
                    process_id: c.pid,
                    process_name: self.process_cache.get_or_resolve(c.pid),
                    process_path: String::new(),
                    direction: c.direction.to_string(),
                    protocol: c.protocol.to_string(),
                    ip_version: format!("IPv{}", c.ip_version),
                    local_ip: c.local_ip,
                    local_port: c.local_port,
                    remote_ip: c.remote_ip,
                    remote_port: c.remote_port,
                    bytes_sent: c.bytes_sent,
                    bytes_received: c.bytes_recv,
                    timestamp: now,
                    payload: None,
                }
            })
            .collect()
    }

    pub fn clear_flows(&mut self) {}
    pub fn flow_counter(&self) -> u64 {
        self.flow_counter.load(Ordering::Relaxed)
    }
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
    pub fn has_admin_rights(&self) -> bool {
        self.driver.summary().elevated
    }
    pub fn is_wfp_available(&self) -> bool {
        self.driver.summary().available
    }
}

impl Default for WFPBackend {
    fn default() -> Self {
        Self::new().unwrap()
    }
}
