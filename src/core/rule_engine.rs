/// Rule Engine - Access Control Rules for Per-App & Per-IP/CIDR/Domain/Port Network Filtering
///
/// Supports:
/// - Per-application blocking (full path or name match)
/// - Per-application + individual IPv4/IPv6 address or CIDR subnet blocking
/// - Per-application + domain (exact/suffix/wildcard) blocking
/// - Global IP/CIDR/domain blocking (when `process_path` is `"*"` or empty with IP/domain set)
/// - Optional remote port / port range and protocol (`TCP`, `UDP`, `ICMP`, `ICMPv6`, `ANY`)
/// - Direction (`Outbound`, `Inbound`, `Both`)
/// - Both **Permanent** (survives restart/reboot via WFP persistent filters / nftables config)
///   and **Temporary** rules with exact wall-clock expiration, live remaining countdown,
///   `extend_ttl`, `make_permanent`, and automatic reaping.
use crate::dns_cache::strip_ipv6_scope;
use crate::types::{current_timestamp_ms, Direction, ProtocolType, RuleAction, RuleDirection, RuleProtocol};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, RwLock};

/// Parsed IP or CIDR network target for firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpTarget {
    V4 { addr: Ipv4Addr, prefix: u8 },
    V6 { addr: Ipv6Addr, prefix: u8 },
}

impl IpTarget {
    /// Parse a single IP (`1.2.3.4`, `2606:4700::1`) or CIDR (`1.2.3.0/24`, `2606:4700::/32`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Empty IP target".to_string());
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = strip_ipv6_scope(ip_part.trim())
                .parse()
                .map_err(|_| format!("Invalid IP address: '{ip_part}'"))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| format!("Invalid CIDR prefix: '{prefix_part}'"))?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => Ok(IpTarget::V4 {
                    addr: apply_v4_mask(v4, prefix),
                    prefix,
                }),
                IpAddr::V6(v6) if prefix <= 128 => Ok(IpTarget::V6 {
                    addr: apply_v6_mask(v6, prefix),
                    prefix,
                }),
                IpAddr::V4(_) => Err(format!("IPv4 CIDR prefix must be 0..=32, got {prefix}")),
                IpAddr::V6(_) => Err(format!("IPv6 CIDR prefix must be 0..=128, got {prefix}")),
            }
        } else {
            let ip: IpAddr = strip_ipv6_scope(trimmed)
                .parse()
                .map_err(|_| format!("Invalid IP address: '{trimmed}'"))?;
            match ip {
                IpAddr::V4(v4) => Ok(IpTarget::V4 {
                    addr: v4,
                    prefix: 32,
                }),
                IpAddr::V6(v6) => Ok(IpTarget::V6 {
                    addr: v6,
                    prefix: 128,
                }),
            }
        }
    }

    /// Check whether `ip` falls inside this single IP or CIDR range.
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpTarget::V4 { addr, prefix }, IpAddr::V4(candidate)) => {
                apply_v4_mask(candidate, prefix) == apply_v4_mask(addr, prefix)
            }
            (IpTarget::V6 { addr, prefix }, IpAddr::V6(candidate)) => {
                apply_v6_mask(candidate, prefix) == apply_v6_mask(addr, prefix)
            }
            // Handle IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
            (IpTarget::V4 { addr, prefix }, IpAddr::V6(candidate)) => {
                if let Some(mapped) = candidate.to_ipv4_mapped() {
                    apply_v4_mask(mapped, prefix) == apply_v4_mask(addr, prefix)
                } else {
                    false
                }
            }
            (IpTarget::V6 { addr, prefix }, IpAddr::V4(candidate)) => {
                // Only match IPv4 against explicit IPv4-mapped IPv6 targets (::ffff:a.b.c.d/96..128),
                // never against broad IPv6 prefixes like ::/0 or ::/64.
                if prefix >= 96 && addr.to_ipv4_mapped().is_some() {
                    let mapped = candidate.to_ipv6_mapped();
                    apply_v6_mask(mapped, prefix) == apply_v6_mask(addr, prefix)
                } else {
                    false
                }
            }
        }
    }

    /// Return host-byte-order IPv4 address & subnet mask (for Windows WFP `FWP_V4_ADDR_AND_MASK`).
    pub fn v4_addr_and_mask(&self) -> Option<(u32, u32)> {
        match *self {
            IpTarget::V4 { addr, prefix } => {
                let mask = v4_prefix_mask(prefix);
                Some((u32::from(addr) & mask, mask))
            }
            IpTarget::V6 { .. } => None,
        }
    }

    /// Return IPv6 bytes & prefix length (for Windows WFP `FWP_V6_ADDR_AND_MASK`).
    pub fn v6_addr_and_prefix(&self) -> Option<([u8; 16], u8)> {
        match *self {
            IpTarget::V6 { addr, prefix } => Some((apply_v6_mask(addr, prefix).octets(), prefix)),
            IpTarget::V4 { .. } => None,
        }
    }

    /// Format as canonical IP or CIDR string.
    pub fn to_canonical(&self) -> String {
        match *self {
            IpTarget::V4 { addr, prefix: 32 } => addr.to_string(),
            IpTarget::V4 { addr, prefix } => format!("{addr}/{prefix}"),
            IpTarget::V6 { addr, prefix: 128 } => addr.to_string(),
            IpTarget::V6 { addr, prefix } => format!("{addr}/{prefix}"),
        }
    }
}

#[inline]
pub fn v4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

#[inline]
fn apply_v4_mask(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr) & v4_prefix_mask(prefix))
}

#[inline]
fn apply_v6_mask(addr: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    if prefix >= 128 {
        return addr;
    }
    let mask = u128::MAX << (128 - prefix);
    Ipv6Addr::from(u128::from(addr) & mask)
}

/// Flow descriptor used when matching fine-grained rules.
#[derive(Debug, Clone, Copy)]
pub struct FlowQuery<'a> {
    pub process_name: &'a str,
    pub process_path: &'a str,
    pub remote_ip: &'a str,
    pub remote_port: u16,
    pub remote_domain: Option<&'a str>,
    pub protocol: ProtocolType,
    pub direction: Direction,
}

/// WFP/Firewall filter callback trait — notifies the firewall backend when rules change.
pub trait WfpFilterCallbacks: Send + Sync {
    /// Called when a rule is added/enabled.
    fn on_rule_added(&self, rule: &AccessRule, filter_id: u32);
    /// Called when a rule is removed/disabled/expired.
    fn on_rule_removed(&self, rule: &AccessRule);
}

/// Access rule for process + remote IP/CIDR/domain/port network filtering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRule {
    /// Rule ID (lower = higher priority)
    pub rule_id: u32,
    /// Process executable path or name substring (`""` or `"*"` = any app when IP/domain is set)
    pub process_path: String,
    /// Optional friendly process display name (e.g. `chrome.exe`)
    #[serde(default)]
    pub process_name: String,
    /// Optional single remote IP or CIDR (`"1.2.3.4"`, `"104.16.0.0/12"`, `"2606:4700::1"`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    /// Optional remote domain or suffix (`"ads.example.com"`, `"*.telemetry.io"`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_domain: Option<String>,
    /// Optional remote port (start of range if `remote_port_end` is also set)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// Optional inclusive end of remote port range
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port_end: Option<u16>,
    /// Protocol filter (`Any`, `Tcp`, `Udp`, `Icmp`, `IcmpV6`)
    #[serde(default)]
    pub protocol: RuleProtocol,
    /// Action (`Allow` or `Block`)
    pub action: RuleAction,
    /// Network direction (`Outbound`, `Inbound`, `Both`)
    pub direction: RuleDirection,
    /// Whether rule is currently active
    pub enabled: bool,
    /// Whether rule is temporary (auto-expires after TTL)
    pub temporary: bool,
    /// Initial / configured TTL in seconds (0 = unlimited)
    pub ttl_seconds: u64,
    /// Creation timestamp (Unix epoch ms)
    pub created_at: u64,
    /// Explicit expiration timestamp (Unix epoch ms) for temporary rules
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Optional human note / reason
    #[serde(default)]
    pub note: String,
}

impl Default for AccessRule {
    fn default() -> Self {
        Self {
            rule_id: 0,
            process_path: String::new(),
            process_name: String::new(),
            remote_ip: None,
            remote_domain: None,
            remote_port: None,
            remote_port_end: None,
            protocol: RuleProtocol::Any,
            action: RuleAction::Block,
            direction: RuleDirection::Both,
            enabled: true,
            temporary: false,
            ttl_seconds: 600,
            created_at: current_timestamp_ms(),
            expires_at: None,
            note: String::new(),
        }
    }
}

impl AccessRule {
    /// Create a new permanent process-level access rule.
    pub fn new(rule_id: u32, process_path: &str, action: RuleAction) -> Self {
        Self {
            rule_id,
            process_path: process_path.to_string(),
            process_name: basename_of(process_path),
            action,
            direction: RuleDirection::Both,
            enabled: true,
            temporary: false,
            ttl_seconds: 600,
            created_at: current_timestamp_ms(),
            expires_at: None,
            ..Self::default()
        }
    }

    /// Create a new access rule with explicit direction.
    pub fn new_with_direction(
        rule_id: u32,
        process_path: &str,
        action: RuleAction,
        direction: RuleDirection,
    ) -> Self {
        let mut r = Self::new(rule_id, process_path, action);
        r.direction = direction;
        r
    }

    /// Create a per-app + per-IP (or CIDR) rule — permanent (`ttl_seconds = None`) or temporary (`Some(secs)`).
    pub fn new_app_ip(
        rule_id: u32,
        process_path: &str,
        process_name: &str,
        remote_ip: &str,
        action: RuleAction,
        direction: RuleDirection,
        ttl_seconds: Option<u64>,
    ) -> Self {
        let now = current_timestamp_ms();
        let (temporary, ttl, expires_at) = match ttl_seconds {
            Some(secs) if secs > 0 => (true, secs, Some(now.saturating_add(secs.saturating_mul(1000)))),
            _ => (false, 0, None),
        };
        let display_name = if process_name.is_empty() {
            basename_of(process_path)
        } else {
            process_name.to_string()
        };
        Self {
            rule_id,
            process_path: process_path.to_string(),
            process_name: display_name,
            remote_ip: Some(remote_ip.trim().to_string()),
            remote_domain: None,
            remote_port: None,
            remote_port_end: None,
            protocol: RuleProtocol::Any,
            action,
            direction,
            enabled: true,
            temporary,
            ttl_seconds: ttl,
            created_at: now,
            expires_at,
            note: String::new(),
        }
    }

    /// True when this rule applies to all applications (global IP/domain block).
    pub fn is_global_app(&self) -> bool {
        let p = self.process_path.trim();
        (p.is_empty() || p == "*") && (self.has_remote_ip() || self.has_remote_domain())
    }

    /// True if a non-empty remote IP/CIDR filter is configured.
    pub fn has_remote_ip(&self) -> bool {
        self.remote_ip
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }

    /// True if a non-empty remote domain filter is configured.
    pub fn has_remote_domain(&self) -> bool {
        self.remote_domain
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }

    /// Validate rule fields before persisting or applying to OS firewall.
    pub fn validate(&self) -> Result<(), String> {
        let has_proc = !self.process_path.trim().is_empty() && self.process_path.trim() != "*";
        let has_ip = self.has_remote_ip();
        let has_domain = self.has_remote_domain();

        if !has_proc && !has_ip && !has_domain {
            return Err(
                "Rule must specify an application path/name, a remote IP/CIDR, or a domain."
                    .to_string(),
            );
        }

        if let Some(ref ip) = self.remote_ip {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                IpTarget::parse(trimmed)?;
            }
        }

        if let Some(ref dom) = self.remote_domain {
            let trimmed = dom.trim();
            if !trimmed.is_empty() {
                if trimmed.starts_with('/') {
                    let Some((body, _)) = crate::suffix_trie::parse_regex_literal(trimmed) else {
                        return Err(format!(
                            "Invalid regex domain pattern '{trimmed}' (use /pattern/ or /pattern/i)"
                        ));
                    };
                    regex::Regex::new(&format!("(?i){body}"))
                        .map_err(|e| format!("Invalid regex domain pattern '{trimmed}': {e}"))?;
                } else {
                    let stripped = trimmed
                        .strip_prefix('=')
                        .or_else(|| trimmed.strip_prefix("*."))
                        .unwrap_or(trimmed);
                    let norm = stripped.trim().trim_matches('.');
                    if norm.is_empty()
                        || norm.chars().any(char::is_whitespace)
                        || norm.contains('/')
                    {
                        return Err(format!("Invalid remote domain pattern '{trimmed}'"));
                    }
                }
            }
        }

        if let (Some(start), Some(end)) = (self.remote_port, self.remote_port_end) {
            if end < start {
                return Err(format!("Invalid port range: {start}-{end} (end < start)"));
            }
        }

        if self.temporary && self.ttl_seconds == 0 && self.expires_at.is_none() {
            return Err("Temporary rule must have TTL > 0 seconds.".to_string());
        }

        Ok(())
    }

    /// Parse `remote_ip` into an `IpTarget` if present.
    pub fn parsed_ip_target(&self) -> Option<IpTarget> {
        self.remote_ip
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| IpTarget::parse(s).ok())
    }

    /// Legacy exact substring matching on process path (preserves existing API & unit tests).
    pub fn matches(&self, process_path: &str) -> bool {
        if self.process_path.is_empty() {
            return false;
        }
        process_path.contains(&self.process_path)
    }

    /// Full multi-dimensional matching against a live network connection/flow.
    pub fn matches_flow(&self, q: &FlowQuery<'_>) -> bool {
        if !self.enabled || self.is_expired() {
            return false;
        }

        // Reject completely blank rules
        if !self.is_global_app() && self.process_path.trim().is_empty() {
            return false;
        }

        // 1. Application match
        if !self.is_global_app() {
            let pat = self.process_path.trim();
            if !process_matches(pat, &self.process_name, q.process_path, q.process_name) {
                return false;
            }
        }

        // 2. Direction match
        match (self.direction, q.direction) {
            (RuleDirection::Both, _) => {}
            (RuleDirection::Outbound, Direction::Outbound | Direction::Bidirectional) => {}
            (RuleDirection::Inbound, Direction::Inbound | Direction::Bidirectional) => {}
            _ => return false,
        }

        // 3. Protocol match
        if !self.protocol.matches_protocol(q.protocol) {
            return false;
        }

        // 4. Remote port / range match
        if let Some(start) = self.remote_port {
            let end = self.remote_port_end.unwrap_or(start);
            if q.remote_port < start || q.remote_port > end {
                return false;
            }
        }

        // 5. Remote IP / CIDR match
        if let Some(ref raw_ip) = self.remote_ip {
            let trimmed = raw_ip.trim();
            if !trimmed.is_empty() {
                let Ok(target) = IpTarget::parse(trimmed) else {
                    return false;
                };
                let Ok(cand) = strip_ipv6_scope(q.remote_ip).parse::<IpAddr>() else {
                    return false;
                };
                if !target.matches_ip(cand) {
                    return false;
                }
            }
        }

        // 6. Remote domain match (`=exact`, `*.wildcard` strict subdomain, suffix, or `/regex/flags`)
        if let Some(ref raw_dom) = self.remote_domain {
            let pat = raw_dom.trim();
            if !pat.is_empty() {
                let Some(actual) = q.remote_domain else {
                    return false;
                };
                if !domain_pattern_matches(pat, actual) {
                    return false;
                }
            }
        }

        true
    }

    /// Effective expiration epoch timestamp in milliseconds (`None` for permanent rules).
    pub fn effective_expires_at_ms(&self) -> Option<u64> {
        if !self.temporary {
            return None;
        }
        if let Some(exp) = self.expires_at {
            return Some(exp);
        }
        if self.ttl_seconds == 0 {
            return None;
        }
        Some(
            self.created_at
                .saturating_add(self.ttl_seconds.saturating_mul(1000)),
        )
    }

    /// Check if this temporary rule has expired.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(current_timestamp_ms())
    }

    /// Deterministic expiry check at a supplied timestamp (ms).
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        match self.effective_expires_at_ms() {
            Some(exp) => now_ms >= exp,
            None => false,
        }
    }

    /// Remaining lifetime in whole seconds (`None` if permanent, `Some(0)` if expired).
    pub fn remaining_seconds(&self) -> Option<u64> {
        let exp = self.effective_expires_at_ms()?;
        let now = current_timestamp_ms();
        Some(exp.saturating_sub(now) / 1000)
    }

    /// Remaining fraction `0.0..=1.0` for UI countdown bars (`None` if permanent).
    pub fn remaining_fraction(&self) -> Option<f32> {
        let exp = self.effective_expires_at_ms()?;
        let total_ms = self.ttl_seconds.saturating_mul(1000).max(1);
        let rem_ms = exp.saturating_sub(current_timestamp_ms());
        Some((rem_ms as f32 / total_ms as f32).clamp(0.0, 1.0))
    }

    /// Extend a temporary rule's deadline by `extra_seconds`.
    pub fn extend_ttl(&mut self, extra_seconds: u64) {
        let now = current_timestamp_ms();
        let base = self.effective_expires_at_ms().unwrap_or(now).max(now);
        let new_exp = base.saturating_add(extra_seconds.saturating_mul(1000));
        self.temporary = true;
        self.expires_at = Some(new_exp);
        self.ttl_seconds = new_exp.saturating_sub(now) / 1000;
        self.enabled = true;
    }

    /// Promote a temporary rule to a permanent rule.
    pub fn make_permanent(&mut self) {
        self.temporary = false;
        self.ttl_seconds = 0;
        self.expires_at = None;
    }

    /// Human-readable target summary (e.g. `142.250.185.206:443`, `*.ads.io`, `ALL IPs`).
    pub fn target_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref ip) = self.remote_ip {
            if !ip.trim().is_empty() {
                parts.push(ip.trim().to_string());
            }
        }
        if let Some(ref dom) = self.remote_domain {
            if !dom.trim().is_empty() {
                parts.push(dom.trim().to_string());
            }
        }
        let host = if parts.is_empty() {
            "ALL IPs".to_string()
        } else {
            parts.join(" / ")
        };
        match (self.remote_port, self.remote_port_end) {
            (Some(s), Some(e)) if e > s => format!("{host}:{s}-{e}"),
            (Some(p), _) => format!("{host}:{p}"),
            _ => host,
        }
    }

    /// Display label for the rule's application scope.
    pub fn app_display(&self) -> String {
        if self.is_global_app() {
            return "* (All Apps)".to_string();
        }
        if !self.process_name.is_empty() {
            return self.process_name.clone();
        }
        basename_of(&self.process_path)
    }
}

/// Extract filename/basename from either Windows (`\`) or Unix (`/`) paths.
pub fn basename_of(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return trimmed.to_string();
    }
    trimmed
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

fn process_matches(rule_path: &str, rule_name: &str, actual_path: &str, actual_name: &str) -> bool {
    let rp = rule_path.trim().to_lowercase();
    let ap = actual_path.trim().to_lowercase();
    let an = actual_name.trim().to_lowercase();
    if !rp.is_empty() {
        let rule_has_dir = rp.contains('\\') || rp.contains('/');
        if rule_has_dir {
            let rp_norm = rp.replace('/', "\\");
            if !ap.is_empty() {
                return ap.replace('/', "\\") == rp_norm;
            }
            // Fall back to basename only when the OS cannot expose the running executable path.
            let rp_base = basename_of(&rp_norm);
            return !an.is_empty() && an == rp_base;
        }
        if !ap.is_empty() && basename_of(&ap) == rp {
            return true;
        }
        if !an.is_empty() && an == rp {
            return true;
        }
        return false;
    }
    let rn = rule_name.trim().to_lowercase();
    !rn.is_empty() && !an.is_empty() && an == rn
}

/// Format remaining countdown nicely (`04:32`, `1h 12m`, `2d 3h`, `EXPIRED`).
pub fn format_countdown(remaining_secs: u64) -> String {
    if remaining_secs == 0 {
        return "EXPIRED".to_string();
    }
    let days = remaining_secs / 86_400;
    let hours = (remaining_secs % 86_400) / 3_600;
    let mins = (remaining_secs % 3_600) / 60;
    let secs = remaining_secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

/// Collection of access rules with priority-based matching (lower `rule_id` = higher priority).
#[derive(Clone)]
pub struct RuleSet {
    rules: Arc<RwLock<Vec<AccessRule>>>,
}

impl RuleSet {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Allocate next unused rule ID.
    pub fn next_id(&self) -> u32 {
        let rules = self.rules.read().unwrap();
        rules
            .iter()
            .map(|r| r.rule_id)
            .max()
            .map(|m| m.saturating_add(1))
            .unwrap_or(1)
    }

    /// Add or replace a rule and re-sort by priority (`rule_id`).
    pub fn add(&self, rule: AccessRule) {
        let mut rules = self.rules.write().unwrap();
        rules.retain(|r| r.rule_id != rule.rule_id);
        rules.push(rule);
        rules.sort_by_key(|r| r.rule_id);
    }

    /// Remove a rule by ID, returning it if it existed.
    pub fn remove(&self, rule_id: u32) -> Option<AccessRule> {
        let mut rules = self.rules.write().unwrap();
        if let Some(pos) = rules.iter().position(|r| r.rule_id == rule_id) {
            Some(rules.remove(pos))
        } else {
            None
        }
    }

    /// Remove all expired temporary rules and return them so the firewall backend can clean them up.
    pub fn reap_expired(&self) -> Vec<AccessRule> {
        let now = current_timestamp_ms();
        let mut rules = self.rules.write().unwrap();
        let mut expired = Vec::new();
        rules.retain(|r| {
            if r.is_expired_at(now) {
                expired.push(r.clone());
                false
            } else {
                true
            }
        });
        expired
    }

    /// Find best matching process-level rule (preserves legacy API & test contract).
    pub fn match_rule(&self, process_path: &str) -> RuleAction {
        let rules = self.rules.read().unwrap();

        for rule in rules.iter() {
            if !rule.enabled || rule.is_expired() {
                continue;
            }
            if rule.has_remote_ip() || rule.has_remote_domain() || rule.remote_port.is_some() {
                continue;
            }
            if rule.matches(process_path) && !rule.process_path.is_empty() {
                return rule.action;
            }
        }

        RuleAction::Allow
    }

    /// Evaluate a full connection/flow against all enabled, non-expired rules.
    /// Returns the first (highest-priority) matching rule, if any.
    pub fn match_flow(&self, query: &FlowQuery<'_>) -> Option<AccessRule> {
        let rules = self.rules.read().unwrap();
        rules.iter().find(|r| r.matches_flow(query)).cloned()
    }

    /// Evaluate a flow and return ALL enabled, non-expired matching rules in priority order
    /// (first element is the winning rule; subsequent elements are shadowed matches).
    pub fn match_all_flows(&self, query: &FlowQuery<'_>) -> Vec<AccessRule> {
        let rules = self.rules.read().unwrap();
        rules
            .iter()
            .filter(|r| r.matches_flow(query))
            .cloned()
            .collect()
    }

    /// Swap priority (`rule_id`) between two existing rules and keep the list sorted.
    pub fn swap_priority(&self, id_a: u32, id_b: u32) -> bool {
        if id_a == id_b {
            return false;
        }
        let mut rules = self.rules.write().unwrap();
        let pos_a = rules.iter().position(|r| r.rule_id == id_a);
        let pos_b = rules.iter().position(|r| r.rule_id == id_b);
        if let (Some(ia), Some(ib)) = (pos_a, pos_b) {
            rules[ia].rule_id = id_b;
            rules[ib].rule_id = id_a;
            rules.sort_by_key(|r| r.rule_id);
            true
        } else {
            false
        }
    }

    pub fn get_rules(&self) -> Vec<AccessRule> {
        self.rules.read().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.rules.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.read().unwrap().is_empty()
    }

    pub fn clear(&self) {
        self.rules.write().unwrap().clear();
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level interface for rule management.
pub struct RuleEngine {
    rule_set: RuleSet,
    wfp_callbacks: Option<Box<dyn WfpFilterCallbacks>>,
}

impl RuleEngine {
    pub fn new() -> Self {
        Self {
            rule_set: RuleSet::new(),
            wfp_callbacks: None,
        }
    }

    /// Create a RuleEngine backed by the process-wide shared RuleSet.
    pub fn global() -> Self {
        Self {
            rule_set: get_rule_set().clone(),
            wfp_callbacks: None,
        }
    }

    pub fn next_rule_id(&self) -> u32 {
        self.rule_set.next_id()
    }

    pub fn set_wfp_callbacks(&mut self, callbacks: Box<dyn WfpFilterCallbacks>) {
        self.wfp_callbacks = Some(callbacks);
    }

    pub fn add_rule(&self, rule: AccessRule, wfp_filter_id: Option<u32>) {
        self.rule_set.add(rule.clone());
        if let Some(ref callbacks) = self.wfp_callbacks {
            if let Some(filter_id) = wfp_filter_id {
                callbacks.on_rule_added(&rule, filter_id);
            }
        }
    }

    pub fn remove_rule(&self, rule_id: u32) -> Option<AccessRule> {
        let removed = self.rule_set.remove(rule_id);
        if let Some(ref callbacks) = self.wfp_callbacks {
            if let Some(ref r) = removed {
                callbacks.on_rule_removed(r);
            }
        }
        removed
    }

    pub fn reap_expired(&self) -> Vec<AccessRule> {
        let expired = self.rule_set.reap_expired();
        if let Some(ref callbacks) = self.wfp_callbacks {
            for r in &expired {
                callbacks.on_rule_removed(r);
            }
        }
        expired
    }

    pub fn evaluate(&self, process_path: &str) -> RuleAction {
        self.rule_set.match_rule(process_path)
    }

    pub fn evaluate_flow(&self, query: &FlowQuery<'_>) -> Option<AccessRule> {
        self.rule_set.match_flow(query)
    }

    pub fn evaluate_all_matches(&self, query: &FlowQuery<'_>) -> Vec<AccessRule> {
        self.rule_set.match_all_flows(query)
    }

    pub fn swap_rule_priority(&self, id_a: u32, id_b: u32) -> bool {
        self.rule_set.swap_priority(id_a, id_b)
    }

    pub fn clear_rules(&self) {
        let rules = self.rule_set.get_rules();
        self.rule_set.clear();
        if let Some(ref callbacks) = self.wfp_callbacks {
            for rule in &rules {
                callbacks.on_rule_removed(rule);
            }
        }
    }

    pub fn toggle_rule_enabled(&self, rule_id: u32) -> Option<AccessRule> {
        let rule = self.get_rule_by_id(rule_id);
        if let Some(mut r) = rule {
            r.enabled = !r.enabled;
            self.rule_set.add(r.clone());
            if let Some(ref callbacks) = self.wfp_callbacks {
                if r.enabled {
                    callbacks.on_rule_added(&r, 0);
                } else {
                    callbacks.on_rule_removed(&r);
                }
            }
            Some(r)
        } else {
            None
        }
    }

    pub fn extend_rule_ttl(&self, rule_id: u32, extra_seconds: u64) -> Option<AccessRule> {
        let mut r = self.get_rule_by_id(rule_id)?;
        r.extend_ttl(extra_seconds);
        self.rule_set.add(r.clone());
        Some(r)
    }

    pub fn make_rule_permanent(&self, rule_id: u32) -> Option<AccessRule> {
        let mut r = self.get_rule_by_id(rule_id)?;
        r.make_permanent();
        self.rule_set.add(r.clone());
        Some(r)
    }

    pub fn get_rules(&self) -> Vec<AccessRule> {
        self.rule_set.get_rules()
    }

    pub fn save_rules(&self) -> Result<(), std::io::Error> {
        let rules = self.rule_set.get_rules();
        crate::core::rule_store::get_rule_store().save(&rules)
    }

    pub fn load_rules(&self) -> Vec<AccessRule> {
        let store = crate::core::rule_store::get_rule_store();
        let rules = store.load();
        let now = current_timestamp_ms();
        let mut active = Vec::new();
        for rule in rules {
            if let Err(err) = rule.validate() {
                tracing::warn!(
                    "[RuleEngine] Skipping invalid rule #{} from disk: {}",
                    rule.rule_id,
                    err
                );
                continue;
            }
            if rule.is_expired_at(now) {
                tracing::info!(
                    "[RuleEngine] Skipping expired temporary rule #{} ({})",
                    rule.rule_id,
                    rule.target_summary()
                );
                continue;
            }
            self.rule_set.add(rule.clone());
            active.push(rule);
        }
        tracing::info!("[RuleEngine] Loaded {} active rules from disk", active.len());
        active
    }

    pub fn get_matching_rules(&self, process_path: &str) -> Vec<AccessRule> {
        let lower = process_path.to_lowercase();
        self.rule_set
            .get_rules()
            .into_iter()
            .filter(|r| {
                !r.process_path.is_empty()
                    && (lower.contains(&r.process_path.to_lowercase())
                        || r.process_name.to_lowercase() == lower)
            })
            .collect()
    }

    pub fn get_rules_for_pid(&self, pid: u32) -> Vec<AccessRule> {
        let process_name = crate::core::resolve_process_name(pid);
        self.get_matching_rules(&process_name)
    }

    pub fn get_rule_by_id(&self, rule_id: u32) -> Option<AccessRule> {
        self.rule_set
            .get_rules()
            .into_iter()
            .find(|r| r.rule_id == rule_id)
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

static REGEX_RULE_CACHE: LazyLock<RwLock<std::collections::HashMap<String, regex::Regex>>> =
    LazyLock::new(|| RwLock::new(std::collections::HashMap::new()));

/// Match a domain against a rule pattern:
/// - `/regex/flags`: case-insensitive regex match (compiled regexes are cached)
/// - `=exact.com`: strict exact match (does NOT match subdomains)
/// - `*.wild.com`: strict wildcard match (requires at least one subdomain label)
/// - `example.com`: suffix match (exact domain OR any subdomain)
pub fn domain_pattern_matches(pattern: &str, actual: &str) -> bool {
    let pat = pattern.trim();
    let act = actual.trim().trim_matches('.').to_lowercase();
    if pat.is_empty() || act.is_empty() {
        return false;
    }
    if let Some((body, _)) = crate::suffix_trie::parse_regex_literal(pat) {
        if let Ok(cache) = REGEX_RULE_CACHE.read() {
            if let Some(re) = cache.get(body) {
                return re.is_match(&act);
            }
        }
        let Ok(compiled) = regex::Regex::new(&format!("(?i){body}")) else {
            return false;
        };
        let hit = compiled.is_match(&act);
        if let Ok(mut cache) = REGEX_RULE_CACHE.write() {
            if cache.len() >= 512 {
                cache.clear();
            }
            cache.insert(body.to_string(), compiled);
        }
        return hit;
    }
    if pat.starts_with('/') {
        return false;
    }
    if let Some(exact) = pat.strip_prefix('=') {
        let clean = exact.trim().trim_matches('.').to_lowercase();
        return !clean.is_empty() && act == clean;
    }
    if let Some(wild) = pat.strip_prefix("*.") {
        let clean = wild.trim().trim_matches('.').to_lowercase();
        return !clean.is_empty() && act.ends_with(&format!(".{clean}"));
    }
    let clean = pat.trim_matches('.').to_lowercase();
    !clean.is_empty() && (act == clean || act.ends_with(&format!(".{clean}")))
}

/// Canonical deduplication key for importing / merging firewall rules.
pub fn rule_dedup_key(r: &AccessRule) -> String {
    let app = if r.is_global_app() {
        "*".to_string()
    } else {
        r.process_path.trim().replace('/', "\\").to_lowercase()
    };
    let ip = r
        .parsed_ip_target()
        .map(|t| t.to_canonical())
        .or_else(|| r.remote_ip.as_deref().map(|s| s.trim().to_lowercase()))
        .unwrap_or_default();
    let dom = r
        .remote_domain
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let port = match (r.remote_port, r.remote_port_end) {
        (Some(s), Some(e)) if e > s => format!("{s}-{e}"),
        (Some(s), _) => s.to_string(),
        _ => String::new(),
    };
    format!(
        "{}|{:?}|{:?}|{:?}|{}|{}|{}",
        app, r.action, r.direction, r.protocol, ip, dom, port
    )
}

/// Detect enabled, non-expired rules that are shadowed or duplicated by an earlier
/// (higher-priority, lower `rule_id`) enabled rule.
pub fn detect_rule_conflicts(rules: &[AccessRule]) -> std::collections::HashMap<u32, Vec<String>> {
    let now = current_timestamp_ms();
    let mut active: Vec<&AccessRule> = rules
        .iter()
        .filter(|r| r.enabled && !r.is_expired_at(now))
        .collect();
    active.sort_by_key(|r| r.rule_id);

    let mut out: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
    for i in 0..active.len() {
        let b = active[i];
        for a in &active[..i] {
            if rule_covers(a, b) {
                let msg = if a.action == b.action {
                    format!(
                        "Duplicate/redundant — shadowed by rule #{} ({} {} → {})",
                        a.rule_id,
                        a.action,
                        a.app_display(),
                        a.target_summary()
                    )
                } else {
                    format!(
                        "CONFLICT ({} overridden) — shadowed by rule #{} ({} {} → {})",
                        b.action,
                        a.rule_id,
                        a.action,
                        a.app_display(),
                        a.target_summary()
                    )
                };
                out.entry(b.rule_id).or_default().push(msg);
            }
        }
    }
    out
}

fn rule_covers(a: &AccessRule, b: &AccessRule) -> bool {
    app_covers(a, b)
        && direction_covers(a.direction, b.direction)
        && protocol_covers(a.protocol, b.protocol)
        && port_covers(a, b)
        && ip_covers(a, b)
        && domain_covers(a, b)
}

fn app_covers(a: &AccessRule, b: &AccessRule) -> bool {
    if a.is_global_app() {
        return true;
    }
    if b.is_global_app() {
        return false;
    }
    let ap = a.process_path.trim().replace('/', "\\").to_lowercase();
    let bp = b.process_path.trim().replace('/', "\\").to_lowercase();
    if ap.is_empty() || bp.is_empty() {
        return false;
    }
    if ap == bp {
        return true;
    }
    // Basename-only rule (`chrome.exe`) covers any full-path rule for that same executable name.
    if !ap.contains('\\') && basename_of(&bp) == ap {
        return true;
    }
    false
}

fn direction_covers(a: RuleDirection, b: RuleDirection) -> bool {
    a == RuleDirection::Both || a == b
}

fn protocol_covers(a: RuleProtocol, b: RuleProtocol) -> bool {
    a == RuleProtocol::Any || a == b
}

fn port_covers(a: &AccessRule, b: &AccessRule) -> bool {
    let Some(a_start) = a.remote_port else {
        return true;
    };
    let Some(b_start) = b.remote_port else {
        return false;
    };
    let a_end = a.remote_port_end.unwrap_or(a_start);
    let b_end = b.remote_port_end.unwrap_or(b_start);
    a_start <= b_start && a_end >= b_end
}

fn ip_covers(a: &AccessRule, b: &AccessRule) -> bool {
    if !a.has_remote_ip() {
        return true;
    }
    let (Some(ta), Some(tb)) = (a.parsed_ip_target(), b.parsed_ip_target()) else {
        return false;
    };
    match (ta, tb) {
        (
            IpTarget::V4 { prefix: pa, .. },
            IpTarget::V4 {
                addr: ab,
                prefix: pb,
            },
        ) => pa <= pb && ta.matches_ip(IpAddr::V4(ab)),
        (
            IpTarget::V6 { prefix: pa, .. },
            IpTarget::V6 {
                addr: ab,
                prefix: pb,
            },
        ) => pa <= pb && ta.matches_ip(IpAddr::V6(ab)),
        _ => false,
    }
}

fn domain_covers(a: &AccessRule, b: &AccessRule) -> bool {
    let a_raw = a.remote_domain.as_deref().map(str::trim).unwrap_or("");
    if a_raw.is_empty() {
        return true;
    }
    let b_raw = b.remote_domain.as_deref().map(str::trim).unwrap_or("");
    if b_raw.is_empty() {
        return false;
    }
    if a_raw.eq_ignore_ascii_case(b_raw) {
        return true;
    }
    // Do not attempt full regex containment equivalence; handle exact identity above & regex-vs-concrete.
    if b_raw.starts_with('/') {
        return false;
    }
    if a_raw.starts_with('/') {
        if let Some(b_exact) = b_raw.strip_prefix('=') {
            return domain_pattern_matches(a_raw, b_exact);
        }
        return false;
    }
    #[derive(Clone, Copy)]
    enum DomKind {
        Exact,
        Wild,
        Suffix,
    }
    let parse = |s: &str| -> (DomKind, String) {
        if let Some(rest) = s.strip_prefix('=') {
            (DomKind::Exact, rest.trim().trim_matches('.').to_lowercase())
        } else if let Some(rest) = s.strip_prefix("*.") {
            (DomKind::Wild, rest.trim().trim_matches('.').to_lowercase())
        } else {
            (DomKind::Suffix, s.trim().trim_matches('.').to_lowercase())
        }
    };
    let (ka, da) = parse(a_raw);
    let (kb, db) = parse(b_raw);
    if da.is_empty() || db.is_empty() {
        return false;
    }
    let same = da == db;
    let b_sub_of_a = db.ends_with(&format!(".{da}"));
    match (ka, kb) {
        (DomKind::Exact, DomKind::Exact) => same,
        (DomKind::Exact, _) => false,
        (DomKind::Suffix, _) => same || b_sub_of_a,
        (DomKind::Wild, DomKind::Wild) => same || b_sub_of_a,
        (DomKind::Wild, DomKind::Exact | DomKind::Suffix) => b_sub_of_a,
    }
}

static RULE_SET_INSTANCE: LazyLock<RuleSet> = LazyLock::new(RuleSet::new);

pub fn get_rule_set() -> &'static RuleSet {
    &RULE_SET_INSTANCE
}

pub fn clear_rule_set() {
    RULE_SET_INSTANCE.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_matching() {
        let engine = RuleEngine::new();
        engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);
        assert_eq!(
            engine.evaluate(r"C:\Windows\System32\notepad.exe"),
            RuleAction::Block
        );
        assert_eq!(
            engine.evaluate(r"C:\Windows\System32\calc.exe"),
            RuleAction::Allow
        );
    }

    #[test]
    fn test_ip_target_ipv4_and_cidr() {
        let single = IpTarget::parse("1.1.1.1").unwrap();
        assert!(single.matches_ip("1.1.1.1".parse().unwrap()));
        assert!(!single.matches_ip("1.1.1.2".parse().unwrap()));
        assert_eq!(single.v4_addr_and_mask(), Some((0x01010101, 0xFFFF_FFFF)));

        let cidr = IpTarget::parse("192.168.1.42/24").unwrap();
        assert_eq!(cidr.to_canonical(), "192.168.1.0/24");
        assert!(cidr.matches_ip("192.168.1.254".parse().unwrap()));
        assert!(!cidr.matches_ip("192.168.2.1".parse().unwrap()));

        assert!(IpTarget::parse("192.168.1.0/33").is_err());
        assert!(IpTarget::parse("not-an-ip").is_err());
    }

    #[test]
    fn test_ip_target_ipv6_and_mapped() {
        let v6 = IpTarget::parse("2606:4700::/32").unwrap();
        assert!(v6.matches_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!v6.matches_ip("2001:4860:4860::8888".parse().unwrap()));

        let v4 = IpTarget::parse("93.184.216.34").unwrap();
        assert!(v4.matches_ip("::ffff:93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn test_per_app_per_ip_flow_matching() {
        let engine = RuleEngine::new();
        let mut rule = AccessRule::new_app_ip(
            1,
            r"C:\Program Files\App\chrome.exe",
            "chrome.exe",
            "104.16.0.0/12",
            RuleAction::Block,
            RuleDirection::Outbound,
            Some(300),
        );
        rule.remote_port = Some(443);
        rule.protocol = RuleProtocol::Tcp;
        engine.add_rule(rule, None);

        // Matching chrome -> Cloudflare:443 TCP outbound
        let q_match = FlowQuery {
            process_name: "chrome.exe",
            process_path: r"C:\Program Files\App\chrome.exe",
            remote_ip: "104.18.12.34",
            remote_port: 443,
            remote_domain: Some("example.com"),
            protocol: ProtocolType::Tcp,
            direction: Direction::Outbound,
        };
        assert_eq!(
            engine.evaluate_flow(&q_match).map(|r| r.action),
            Some(RuleAction::Block)
        );

        // Different app -> same IP should NOT match!
        let mut q_other_app = q_match;
        q_other_app.process_name = "firefox.exe";
        q_other_app.process_path = r"C:\Program Files\Firefox\firefox.exe";
        assert!(engine.evaluate_flow(&q_other_app).is_none());

        // Same app -> different IP should NOT match!
        let mut q_other_ip = q_match;
        q_other_ip.remote_ip = "8.8.8.8";
        assert!(engine.evaluate_flow(&q_other_ip).is_none());

        // Same app -> same IP, different port should NOT match!
        let mut q_other_port = q_match;
        q_other_port.remote_port = 80;
        assert!(engine.evaluate_flow(&q_other_port).is_none());
    }

    #[test]
    fn test_temporary_rule_extend_and_make_permanent() {
        let mut r = AccessRule::new_app_ip(
            10,
            "curl.exe",
            "curl.exe",
            "1.1.1.1",
            RuleAction::Block,
            RuleDirection::Outbound,
            Some(60),
        );
        assert!(r.temporary);
        assert!(!r.is_expired());
        assert!(r.remaining_seconds().unwrap() <= 60);

        r.extend_ttl(900);
        assert!(r.remaining_seconds().unwrap() >= 950);

        r.make_permanent();
        assert!(!r.temporary);
        assert!(r.remaining_seconds().is_none());
        assert!(!r.is_expired());
    }

    #[test]
    fn test_reap_expired_rules() {
        let engine = RuleEngine::new();
        let mut expired = AccessRule::new_app_ip(
            1,
            "app.exe",
            "app.exe",
            "1.2.3.4",
            RuleAction::Block,
            RuleDirection::Both,
            Some(10),
        );
        expired.created_at = 1000;
        expired.expires_at = Some(2000);
        let perm = AccessRule::new(2, "keep.exe", RuleAction::Block);
        engine.add_rule(expired, None);
        engine.add_rule(perm, None);

        let reaped = engine.reap_expired();
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].rule_id, 1);
        assert_eq!(engine.get_rules().len(), 1);
        assert_eq!(engine.get_rules()[0].rule_id, 2);
    }

    #[test]
    fn test_backward_compat_toml_deserialization() {
        let legacy_toml = r#"
rule_id = 3
process_path = "notepad.exe"
action = "Block"
direction = "Outbound"
enabled = true
temporary = false
ttl_seconds = 600
created_at = 1700000000000
"#;
        let parsed: AccessRule = toml::from_str(legacy_toml).unwrap();
        assert_eq!(parsed.rule_id, 3);
        assert_eq!(parsed.remote_ip, None);
        assert_eq!(parsed.protocol, RuleProtocol::Any);
        assert!(!parsed.temporary);
    }

    #[test]
    fn test_edge_cases_ipv6_full_path_domain_and_config_nan() {
        let v6_all = IpTarget::parse("::/0").unwrap();
        assert!(!v6_all.matches_ip("1.2.3.4".parse().unwrap()));
        assert!(v6_all.matches_ip("2606:4700::1".parse().unwrap()));

        let v6_mapped = IpTarget::parse("::ffff:192.0.2.1/128").unwrap();
        assert!(v6_mapped.matches_ip("192.0.2.1".parse().unwrap()));
        assert!(!v6_mapped.matches_ip("192.0.2.2".parse().unwrap()));

        assert!(process_matches(
            r"C:\Tools\curl.exe",
            "curl.exe",
            r"C:\Tools\curl.exe",
            "curl.exe"
        ));
        assert!(!process_matches(
            r"C:\Tools\curl.exe",
            "curl.exe",
            r"C:\Windows\System32\curl.exe",
            "curl.exe"
        ));
        assert!(process_matches(
            r"C:\Tools\curl.exe",
            "curl.exe",
            "",
            "curl.exe"
        ));

        let mut bad_dom = AccessRule::new_app_ip(
            7,
            "*",
            "*",
            "",
            RuleAction::Block,
            RuleDirection::Outbound,
            None,
        );
        bad_dom.remote_ip = None;
        bad_dom.remote_domain = Some("*.".to_string());
        assert!(bad_dom.validate().is_err());

        let mut cfg = crate::config::AppConfig::default();
        cfg.ui_scale = f32::NAN;
        cfg.cpu_spike_threshold = f32::INFINITY;
        cfg.sanitize();
        assert_eq!(cfg.ui_scale, 1.0);
        assert_eq!(cfg.cpu_spike_threshold, 80.0);

        assert_eq!(
            crate::core::encryption_detector::TLSHandshakeAnalyzer::detect_tls_version(&[
                0x16, 0x03, 0x01, 0x00, 0x05
            ]),
            Some("TLS 1.0".to_string())
        );
        assert_eq!(
            crate::core::encryption_detector::TLSHandshakeAnalyzer::detect_tls_version(&[
                0x16, 0x03, 0x03, 0x00, 0x05
            ]),
            Some("TLS 1.2+".to_string())
        );
    }

    #[test]
    fn test_domain_modes_conflicts_and_priority_swap() {
        // Exact, strict wildcard, suffix, regex
        assert!(domain_pattern_matches("=example.com", "example.com"));
        assert!(!domain_pattern_matches("=example.com", "sub.example.com"));

        assert!(!domain_pattern_matches("*.example.com", "example.com"));
        assert!(domain_pattern_matches("*.example.com", "sub.example.com"));

        assert!(domain_pattern_matches("example.com", "example.com"));
        assert!(domain_pattern_matches("example.com", "a.b.example.com"));

        assert!(domain_pattern_matches("/^ads\\d*\\./i", "ads42.tracker.io"));
        assert!(!domain_pattern_matches("/^ads\\d*\\./i", "good.tracker.io"));

        // Invalid regex must fail validation
        let mut bad_re = AccessRule::default();
        bad_re.rule_id = 1;
        bad_re.process_path = "*".to_string();
        bad_re.remote_domain = Some("/[unclosed/".to_string());
        assert!(bad_re.validate().is_err());

        // Evaluate all matches + conflict detection + priority swap
        let engine = RuleEngine::new();
        let mut r1 = AccessRule::default();
        r1.rule_id = 1;
        r1.process_path = "*".to_string();
        r1.remote_domain = Some("tracker.io".to_string());
        r1.action = RuleAction::Block;

        let mut r2 = AccessRule::default();
        r2.rule_id = 2;
        r2.process_path = "chrome.exe".to_string();
        r2.remote_domain = Some("=api.tracker.io".to_string());
        r2.action = RuleAction::Allow;

        engine.add_rule(r1, None);
        engine.add_rule(r2, None);

        let q = FlowQuery {
            process_name: "chrome.exe",
            process_path: r"C:\Apps\chrome.exe",
            remote_ip: "198.51.100.10",
            remote_port: 443,
            remote_domain: Some("api.tracker.io"),
            protocol: ProtocolType::Tcp,
            direction: Direction::Outbound,
        };
        let all = engine.evaluate_all_matches(&q);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].rule_id, 1);
        assert_eq!(all[0].action, RuleAction::Block);

        let conflicts = detect_rule_conflicts(&engine.get_rules());
        assert!(conflicts.contains_key(&2));
        assert!(conflicts[&2][0].starts_with("CONFLICT"));

        assert!(engine.swap_rule_priority(1, 2));
        let all_after = engine.evaluate_all_matches(&q);
        assert_eq!(all_after[0].action, RuleAction::Allow);
        assert!(detect_rule_conflicts(&engine.get_rules()).is_empty());
    }
}
