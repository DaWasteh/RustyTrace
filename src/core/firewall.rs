/// Cross-Platform Firewall Rule Manager & Audit Log
///
/// Reconciles `RuleEngine` rules against the active OS firewall backend:
/// - Windows: native user-mode WFP (`fwpuclnt.dll`) with per-app AppId + per-IP/CIDR/port/proto
/// - Linux/Ubuntu: `nftables` (`inet rustytrace`) with cgroup v2 per-app + IP/CIDR/port/proto
/// - macOS: `pfctl` anchor `com.rustytrace` (IP/CIDR/port/proto, honestly labeled HostWideIp)
use crate::core::rule_engine::{AccessRule, RuleEngine};
use crate::types::current_timestamp_ms;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Honest enforcement scope reported for each active OS firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementScope {
    /// True kernel per-application + IP/port filtering (Windows WFP AppId).
    PerAppKernelWfp,
    /// True kernel per-application cgroup v2 + IP/port filtering (Linux nftables).
    PerAppCgroupNft,
    /// Host-wide IP/port filtering (explicit global rule, or OS fallback when per-app isolation unavailable).
    HostWideIp { reason: String },
}

/// Live OS enforcement status of a single `AccessRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleEnforcementState {
    /// Enforced in the OS kernel firewall right now.
    Active {
        backend: String,
        scope: EnforcementScope,
        filter_count: usize,
        persistent: bool,
        resolved_targets: Vec<String>,
    },
    /// Rule is saved & matched in UI, waiting for Administrator / root elevation.
    NeedsElevation,
    /// Rule is disabled by user.
    Disabled,
    /// Rule is temporary and has expired.
    Expired,
    /// Application executable path could not be resolved yet (will auto-apply when app runs).
    PendingAppPath { hint: String },
    /// Domain rule has no resolved IP addresses yet.
    PendingDns { domain: String },
    /// Backend error when applying filter.
    Error(String),
}

impl RuleEnforcementState {
    pub fn short_badge(&self) -> &'static str {
        match self {
            RuleEnforcementState::Active {
                scope: EnforcementScope::PerAppKernelWfp,
                persistent: true,
                ..
            } => "WFP PERM",
            RuleEnforcementState::Active {
                scope: EnforcementScope::PerAppKernelWfp,
                persistent: false,
                ..
            } => "WFP TEMP",
            RuleEnforcementState::Active {
                scope: EnforcementScope::PerAppCgroupNft,
                ..
            } => "NFT APP",
            RuleEnforcementState::Active {
                scope: EnforcementScope::HostWideIp { .. },
                ..
            } => "HOST IP",
            RuleEnforcementState::NeedsElevation => "NEEDS ADMIN",
            RuleEnforcementState::Disabled => "DISABLED",
            RuleEnforcementState::Expired => "EXPIRED",
            RuleEnforcementState::PendingAppPath { .. } => "WAIT APP",
            RuleEnforcementState::PendingDns { .. } => "WAIT DNS",
            RuleEnforcementState::Error(_) => "ERROR",
        }
    }

    pub fn is_enforced(&self) -> bool {
        matches!(self, RuleEnforcementState::Active { .. })
    }
}

/// Entry in the firewall audit/event feed shown on Dashboard & Rules view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallEvent {
    pub timestamp_ms: u64,
    pub severity: EventSeverity,
    pub message: String,
    pub rule_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSeverity {
    Info,
    Success,
    Warning,
    Error,
}

/// Summary of the OS firewall backend capabilities & live state.
#[derive(Debug, Clone, Default)]
pub struct FirewallBackendSummary {
    pub backend_name: String,
    pub elevated: bool,
    pub available: bool,
    pub per_app_supported: bool,
    pub persistent_supported: bool,
    pub active_kernel_filters: usize,
    pub status_detail: String,
}

/// Handle representing installed OS filter identifiers for a single rule.
#[derive(Debug, Clone, Default)]
pub struct InstalledRuleHandle {
    pub wfp_filter_ids: Vec<u64>,
    pub nft_handles: Vec<(String, u64)>,
    pub cgroup_path: Option<String>,
    pub state: Option<RuleEnforcementState>,
}

/// Coordinates `RuleEngine`, persistence (`rules.toml`), TTL expiration, and OS firewall enforcement.
pub struct FirewallManager {
    pub engine: RuleEngine,
    backend: Box<dyn crate::platform::FirewallDriver>,
    handles: HashMap<u32, InstalledRuleHandle>,
    states: HashMap<u32, RuleEnforcementState>,
    events: VecDeque<FirewallEvent>,
    /// Resolved domains last synced per rule_id -> IP strings
    domain_ips: HashMap<u32, Vec<String>>,
    /// Killed sockets total during session
    pub sockets_killed: u64,
}

impl FirewallManager {
    pub fn new(engine: RuleEngine) -> Self {
        let mut backend = crate::platform::create_firewall_driver();
        let mut events = VecDeque::with_capacity(200);
        match backend.initialize() {
            Ok(msg) => {
                events.push_front(FirewallEvent {
                    timestamp_ms: current_timestamp_ms(),
                    severity: if backend.summary().available {
                        EventSeverity::Success
                    } else {
                        EventSeverity::Warning
                    },
                    message: msg,
                    rule_id: None,
                });
            }
            Err(err) => {
                events.push_front(FirewallEvent {
                    timestamp_ms: current_timestamp_ms(),
                    severity: EventSeverity::Error,
                    message: format!("Firewall init error: {err}"),
                    rule_id: None,
                });
            }
        }

        let mut mgr = Self {
            engine,
            backend,
            handles: HashMap::new(),
            states: HashMap::new(),
            events,
            domain_ips: HashMap::new(),
            sockets_killed: 0,
        };

        // Load persisted rules & reconcile against OS firewall (purge orphaned persistent
        // filters on startup even when rules.toml is empty or all temporary rules expired).
        let loaded = mgr.engine.load_rules();
        if !loaded.is_empty() || mgr.backend.summary().available {
            mgr.resync_all(false);
        }
        mgr
    }

    fn log(&mut self, severity: EventSeverity, rule_id: Option<u32>, message: impl Into<String>) {
        let msg = message.into();
        tracing::info!("[Firewall] {}", msg);
        self.events.push_front(FirewallEvent {
            timestamp_ms: current_timestamp_ms(),
            severity,
            message: msg,
            rule_id,
        });
        while self.events.len() > 200 {
            self.events.pop_back();
        }
    }

    pub fn summary(&self) -> FirewallBackendSummary {
        let mut s = self.backend.summary();
        s.active_kernel_filters = self
            .backend
            .count_installed_filters()
            .unwrap_or_else(|_| self.handles.values().map(|h| h.wfp_filter_ids.len() + h.nft_handles.len()).sum());
        s
    }

    pub fn enforcement_state(&self, rule_id: u32) -> RuleEnforcementState {
        self.states
            .get(&rule_id)
            .cloned()
            .unwrap_or(RuleEnforcementState::Disabled)
    }

    pub fn all_states(&self) -> HashMap<u32, RuleEnforcementState> {
        self.states.clone()
    }

    pub fn events(&self) -> Vec<FirewallEvent> {
        self.events.iter().cloned().collect()
    }

    /// Add or update a rule, save `rules.toml`, enforce in OS firewall, and optionally kill active matching TCP connections.
    pub fn upsert_rule(&mut self, rule: AccessRule, kill_existing: bool) -> Result<RuleEnforcementState, String> {
        rule.validate()?;

        // Remove previous OS filter if replacing an existing rule ID
        if let Some(old) = self.handles.remove(&rule.rule_id) {
            let _ = self.backend.remove_rule(rule.rule_id, &old);
        }

        self.engine.add_rule(rule.clone(), None);
        if let Err(e) = self.engine.save_rules() {
            self.log(
                EventSeverity::Warning,
                Some(rule.rule_id),
                format!("Rule #{} added, failed to save rules.toml: {e}", rule.rule_id),
            );
        }

        let state = self.apply_single(&rule);

        // Immediately terminate already-established TCP connections matching a newly active Block rule
        if kill_existing
            && rule.enabled
            && rule.action == crate::types::RuleAction::Block
            && !rule.is_expired()
            && self.backend.summary().elevated
        {
            let killed = self.backend.kill_matching_connections(&rule);
            if killed > 0 {
                self.sockets_killed += killed as u64;
                self.log(
                    EventSeverity::Info,
                    Some(rule.rule_id),
                    format!("Terminated {killed} active connection(s) for rule #{}", rule.rule_id),
                );
            }
        }

        let scope_label = if rule.temporary {
            format!("temp {}s", rule.ttl_seconds)
        } else {
            "permanent".to_string()
        };
        self.log(
            if state.is_enforced() {
                EventSeverity::Success
            } else {
                EventSeverity::Warning
            },
            Some(rule.rule_id),
            format!(
                "{} {} -> {} ({}) [{}]",
                rule.action,
                rule.app_display(),
                rule.target_summary(),
                scope_label,
                state.short_badge()
            ),
        );

        Ok(state)
    }

    /// Delete a rule completely (OS filter + RuleEngine + rules.toml).
    pub fn delete_rule(&mut self, rule_id: u32) {
        if let Some(handle) = self.handles.remove(&rule_id) {
            if let Err(e) = self.backend.remove_rule(rule_id, &handle) {
                self.log(
                    EventSeverity::Error,
                    Some(rule_id),
                    format!("Error removing OS filter for rule #{rule_id}: {e}"),
                );
            }
        }
        self.states.remove(&rule_id);
        self.domain_ips.remove(&rule_id);
        if let Some(removed) = self.engine.remove_rule(rule_id) {
            let _ = self.engine.save_rules();
            self.log(
                EventSeverity::Info,
                Some(rule_id),
                format!(
                    "Removed rule #{rule_id}: {} {} -> {}",
                    removed.action,
                    removed.app_display(),
                    removed.target_summary()
                ),
            );
        }
    }

    /// Toggle enabled/disabled state and update OS filter.
    pub fn toggle_rule(&mut self, rule_id: u32, kill_existing: bool) {
        if let Some(updated) = self.engine.toggle_rule_enabled(rule_id) {
            let _ = self.engine.save_rules();
            if updated.enabled {
                let st = self.apply_single(&updated);
                if kill_existing
                    && updated.action == crate::types::RuleAction::Block
                    && self.backend.summary().elevated
                {
                    let killed = self.backend.kill_matching_connections(&updated);
                    self.sockets_killed += killed as u64;
                }
                self.log(
                    EventSeverity::Info,
                    Some(rule_id),
                    format!("Enabled rule #{rule_id} [{}]", st.short_badge()),
                );
            } else {
                if let Some(handle) = self.handles.remove(&rule_id) {
                    let _ = self.backend.remove_rule(rule_id, &handle);
                }
                self.states.insert(rule_id, RuleEnforcementState::Disabled);
                self.log(EventSeverity::Info, Some(rule_id), format!("Disabled rule #{rule_id}"));
            }
        }
    }

    /// Extend a temporary rule by `extra_seconds` (if previously permanent, replace its persistent filter).
    pub fn extend_rule(&mut self, rule_id: u32, extra_seconds: u64) {
        let was_permanent = self
            .engine
            .get_rules()
            .into_iter()
            .find(|r| r.rule_id == rule_id)
            .is_some_and(|r| !r.temporary);
        if let Some(updated) = self.engine.extend_rule_ttl(rule_id, extra_seconds) {
            let _ = self.engine.save_rules();
            if was_permanent {
                if let Some(old) = self.handles.remove(&rule_id) {
                    let _ = self.backend.remove_rule(rule_id, &old);
                }
                let _ = self.apply_single(&updated);
            } else if !self.handles.contains_key(&rule_id) {
                let _ = self.apply_single(&updated);
            }
            self.log(
                EventSeverity::Info,
                Some(rule_id),
                format!("Extended temporary rule #{rule_id} by +{extra_seconds}s"),
            );
        }
    }

    /// Convert a temporary rule into a permanent OS filter (persistent across reboot on Windows WFP!).
    pub fn make_rule_permanent(&mut self, rule_id: u32) {
        if let Some(updated) = self.engine.make_rule_permanent(rule_id) {
            let _ = self.engine.save_rules();
            if let Some(old) = self.handles.remove(&rule_id) {
                let _ = self.backend.remove_rule(rule_id, &old);
            }
            let st = self.apply_single(&updated);
            self.log(
                EventSeverity::Success,
                Some(rule_id),
                format!(
                    "Promoted rule #{rule_id} to PERMANENT [{}]",
                    st.short_badge()
                ),
            );
        }
    }

    /// Periodic maintenance tick:
    /// 1. Reap expired temporary rules and delete their OS firewall filters immediately.
    /// 2. Re-check `PendingAppPath` or domain rules in case the app launched or DNS changed.
    pub fn tick_maintenance(&mut self) -> bool {
        let mut changed = false;

        let expired = self.engine.reap_expired();
        for rule in expired {
            if let Some(handle) = self.handles.remove(&rule.rule_id) {
                let _ = self.backend.remove_rule(rule.rule_id, &handle);
            }
            self.states.remove(&rule.rule_id);
            self.domain_ips.remove(&rule.rule_id);
            self.log(
                EventSeverity::Info,
                Some(rule.rule_id),
                format!(
                    "Temporary rule #{} expired & unblocked: {} -> {}",
                    rule.rule_id,
                    rule.app_display(),
                    rule.target_summary()
                ),
            );
            changed = true;
        }
        if changed {
            let _ = self.engine.save_rules();
        }

        if !self.backend.summary().available {
            return changed;
        }

        // Re-check pending app path rules & domain IP changes
        let rules = self.engine.get_rules();
        for rule in rules {
            if !rule.enabled || rule.is_expired() {
                continue;
            }
            let current = self.states.get(&rule.rule_id);
            if matches!(current, Some(RuleEnforcementState::PendingAppPath { .. })) {
                let paths = crate::core::process_info::resolve_matching_exe_paths(&rule.process_path);
                if !paths.is_empty() {
                    let st = self.apply_single(&rule);
                    self.log(
                        EventSeverity::Success,
                        Some(rule.rule_id),
                        format!(
                            "App appeared — enforced rule #{} [{}]",
                            rule.rule_id,
                            st.short_badge()
                        ),
                    );
                    changed = true;
                }
            } else if let Some(ref dom) = rule.remote_domain {
                if !dom.trim().is_empty() {
                    let mut ips: Vec<String> = crate::dns_cache::resolve_domain_ips(dom)
                        .into_iter()
                        .map(|ip| ip.to_string())
                        .collect();
                    ips.sort();
                    ips.dedup();
                    let prev = self.domain_ips.get(&rule.rule_id);
                    if !ips.is_empty() && prev != Some(&ips) {
                        if let Some(old) = self.handles.remove(&rule.rule_id) {
                            let _ = self.backend.remove_rule(rule.rule_id, &old);
                        }
                        self.domain_ips.insert(rule.rule_id, ips);
                        let _ = self.apply_single(&rule);
                        changed = true;
                    }
                }
            }
        }

        changed
    }

    /// Swap priority (`rule_id`) between two rules, persist `rules.toml`, and resync kernel weights.
    pub fn swap_rule_priority(&mut self, id_a: u32, id_b: u32) -> bool {
        if !self.engine.swap_rule_priority(id_a, id_b) {
            return false;
        }
        let dom_a = self.domain_ips.remove(&id_a);
        let dom_b = self.domain_ips.remove(&id_b);
        if let Some(v) = dom_a {
            self.domain_ips.insert(id_b, v);
        }
        if let Some(v) = dom_b {
            self.domain_ips.insert(id_a, v);
        }
        let _ = self.engine.save_rules();
        self.resync_all(false);
        self.log(
            EventSeverity::Info,
            None,
            format!("Swapped rule priority between #{id_a} and #{id_b}"),
        );
        true
    }

    /// Import rules (from a TOML/JSON backup, blocklist, or offline preset).
    /// Returns `(added, skipped_duplicates, skipped_invalid)`.
    pub fn import_rules(
        &mut self,
        incoming: Vec<AccessRule>,
        replace: bool,
        kill_existing: bool,
    ) -> Result<(usize, usize, usize), String> {
        let mut valid_rules = Vec::with_capacity(incoming.len());
        let mut skipped_invalid = 0usize;
        for r in incoming {
            if r.validate().is_ok() {
                valid_rules.push(r);
            } else {
                skipped_invalid += 1;
            }
        }
        if valid_rules.is_empty() && !replace {
            return Err(if skipped_invalid > 0 {
                format!("No valid rules to import ({skipped_invalid} invalid skipped).")
            } else {
                "No rules to import.".to_string()
            });
        }

        if replace {
            self.handles.clear();
            self.states.clear();
            self.domain_ips.clear();
            self.engine.clear_rules();
        }

        let mut existing_keys: std::collections::HashSet<String> = self
            .engine
            .get_rules()
            .iter()
            .map(crate::core::rule_engine::rule_dedup_key)
            .collect();
        let mut used_ids: std::collections::HashSet<u32> = self
            .engine
            .get_rules()
            .iter()
            .map(|r| r.rule_id)
            .collect();
        let mut next_id = self.engine.next_rule_id().max(1);

        let mut added = 0usize;
        let mut skipped_dup = 0usize;
        for mut rule in valid_rules {
            let key = crate::core::rule_engine::rule_dedup_key(&rule);
            if !existing_keys.insert(key) {
                skipped_dup += 1;
                continue;
            }
            if rule.rule_id == 0 || used_ids.contains(&rule.rule_id) {
                while used_ids.contains(&next_id) {
                    next_id = next_id.saturating_add(1);
                }
                rule.rule_id = next_id;
                next_id = next_id.saturating_add(1);
            }
            used_ids.insert(rule.rule_id);
            self.engine.add_rule(rule, None);
            added += 1;
        }

        if let Err(e) = self.engine.save_rules() {
            self.log(
                EventSeverity::Warning,
                None,
                format!("Imported {added} rule(s), failed to save rules.toml: {e}"),
            );
        }
        self.resync_all(kill_existing);
        self.log(
            EventSeverity::Success,
            None,
            format!(
                "Imported {added} rule(s) ({}, {skipped_dup} duplicate(s), {skipped_invalid} invalid skipped)",
                if replace { "replaced all" } else { "merged" }
            ),
        );
        Ok((added, skipped_dup, skipped_invalid))
    }

    /// Purge all RustyTrace OS firewall filters and cleanly re-install every enabled rule.
    pub fn resync_all(&mut self, kill_existing: bool) {
        self.handles.clear();
        self.states.clear();
        if self.backend.summary().available {
            let _ = self.backend.purge_all_rustytrace_filters();
        }
        let rules = self.engine.get_rules();
        let mut active_count = 0usize;
        for rule in &rules {
            let st = self.apply_single(rule);
            if st.is_enforced() {
                active_count += 1;
                if kill_existing && rule.action == crate::types::RuleAction::Block {
                    self.sockets_killed += self.backend.kill_matching_connections(rule) as u64;
                }
            }
        }
        self.log(
            EventSeverity::Info,
            None,
            format!(
                "Synchronized {} rule(s) ({active_count} enforced in kernel)",
                rules.len()
            ),
        );
    }

    /// Remove all rules AND purge all RustyTrace filters from the OS firewall.
    pub fn purge_all(&mut self) -> Result<usize, String> {
        let removed_kernel = if self.backend.summary().available {
            self.backend.purge_all_rustytrace_filters()?
        } else {
            0
        };
        self.handles.clear();
        self.states.clear();
        self.domain_ips.clear();
        self.engine.clear_rules();
        let _ = self.engine.save_rules();
        self.log(
            EventSeverity::Warning,
            None,
            format!("Purged all rules & {removed_kernel} kernel firewall filter(s)"),
        );
        Ok(removed_kernel)
    }

    /// Explicitly kill a single TCP connection by 4-tuple.
    pub fn kill_tcp_connection(
        &mut self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Result<(), String> {
        self.backend
            .kill_single_tcp(local_ip, local_port, remote_ip, remote_port)?;
        self.sockets_killed += 1;
        self.log(
            EventSeverity::Info,
            None,
            format!("Terminated TCP connection {local_ip}:{local_port} -> {remote_ip}:{remote_port}"),
        );
        Ok(())
    }

    fn apply_single(&mut self, rule: &AccessRule) -> RuleEnforcementState {
        if let Err(err) = rule.validate() {
            let st = RuleEnforcementState::Error(format!("Invalid rule: {err}"));
            self.states.insert(rule.rule_id, st.clone());
            return st;
        }
        if !rule.enabled {
            self.states.insert(rule.rule_id, RuleEnforcementState::Disabled);
            return RuleEnforcementState::Disabled;
        }
        if rule.is_expired() {
            self.states.insert(rule.rule_id, RuleEnforcementState::Expired);
            return RuleEnforcementState::Expired;
        }
        if !self.backend.summary().elevated {
            self.states
                .insert(rule.rule_id, RuleEnforcementState::NeedsElevation);
            return RuleEnforcementState::NeedsElevation;
        }
        if !self.backend.summary().available {
            let st = RuleEnforcementState::Error(self.backend.summary().status_detail);
            self.states.insert(rule.rule_id, st.clone());
            return st;
        }

        // Resolve domain IPs if domain rule
        let extra_ips = if let Some(ref dom) = rule.remote_domain {
            if !dom.trim().is_empty() {
                let ips = crate::dns_cache::resolve_domain_ips(dom);
                let mut strs: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                strs.sort();
                strs.dedup();
                self.domain_ips.insert(rule.rule_id, strs);
                if ips.is_empty() && !rule.has_remote_ip() {
                    let st = RuleEnforcementState::PendingDns {
                        domain: dom.clone(),
                    };
                    self.states.insert(rule.rule_id, st.clone());
                    return st;
                }
                ips
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        match self.backend.apply_rule(rule, &extra_ips) {
            Ok(handle) => {
                let state = handle.state.clone().unwrap_or(RuleEnforcementState::Disabled);
                self.handles.insert(rule.rule_id, handle);
                self.states.insert(rule.rule_id, state.clone());
                state
            }
            Err(err) => {
                let st = RuleEnforcementState::Error(err);
                self.states.insert(rule.rule_id, st.clone());
                st
            }
        }
    }
}
