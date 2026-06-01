use crate::types::{current_timestamp_ms, RuleAction, RuleDirection};
/// Rule Engine - Access Control Rules for Process Network Filtering
///
/// Implements priority-based rule matching with TTL support.
/// Rules are sorted by rule_id (0 = highest priority).
///
/// Based on the original Python AccessRule implementation.
///
/// FIX: Rule matching logic corrected.
/// Original Python: `self.process_path in process_path`
/// This means: "is the rule's process_path a substring of the actual process_path?"
/// e.g., "notepad.exe" in "C:\Windows\System32\notepad.exe" -> true
///
/// The plan had this backwards: `self.process_path.contains(process_path)`
/// This would check if "notepad.exe" contains "C:\Windows\System32\notepad.exe" -> false
///
/// Correct Rust: `process_path.contains(&self.process_path)`
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use std::sync::{Arc, RwLock};

/// WFP filter callback trait — allows RuleEngine to notify about filter changes
pub trait WfpFilterCallbacks: Send + Sync {
    /// Called when a rule is added/enabled — should create WFP filter
    fn on_rule_added(&self, rule: &AccessRule, filter_id: u32);
    /// Called when a rule is removed/disabled — should remove WFP filter
    fn on_rule_removed(&self, rule: &AccessRule);
}

/// Access rule for process-based network filtering
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRule {
    /// Rule ID (lower = higher priority)
    pub rule_id: u32,
    /// Process path or substring to match
    pub process_path: String,
    /// Action to take
    pub action: RuleAction,
    /// Network direction (inbound/outbound/both)
    pub direction: RuleDirection,
    /// Whether rule is active (enabled/disabled)
    pub enabled: bool,
    /// Whether rule is temporary
    pub temporary: bool,
    /// TTL in seconds (0 = unlimited)
    pub ttl_seconds: u64,
    /// Creation timestamp
    pub created_at: u64,
}

impl AccessRule {
    /// Create a new access rule
    pub fn new(rule_id: u32, process_path: &str, action: RuleAction) -> Self {
        Self {
            rule_id,
            process_path: process_path.to_string(),
            action,
            direction: RuleDirection::Both,
            enabled: true,
            temporary: false,
            ttl_seconds: 600,
            created_at: current_timestamp_ms(),
        }
    }

    /// Create a new access rule with direction
    pub fn new_with_direction(
        rule_id: u32,
        process_path: &str,
        action: RuleAction,
        direction: RuleDirection,
    ) -> Self {
        Self {
            rule_id,
            process_path: process_path.to_string(),
            action,
            direction,
            enabled: true,
            temporary: false,
            ttl_seconds: 600,
            created_at: current_timestamp_ms(),
        }
    }

    /// Check if this rule matches the given process path
    ///
    /// FIX: Uses `process_path.contains(&self.process_path)` to match
    /// the original Python behavior: `self.process_path in process_path`
    ///
    /// Examples:
    /// - Rule: "notepad.exe", Process: "C:\Windows\System32\notepad.exe" -> true
    /// - Rule: "chrome.exe", Process: "C:\Program Files\Chrome\firefox.exe" -> false
    pub fn matches(&self, process_path: &str) -> bool {
        if self.process_path.is_empty() {
            return false;
        }
        // FIX: Correct substring matching (process_path contains the rule's pattern)
        process_path.contains(&self.process_path)
    }

    /// Check if rule is expired (TTL check)
    /// MVP: Rules never expire (placeholder for production)
    pub fn is_expired(&self) -> bool {
        if !self.temporary || self.ttl_seconds == 0 {
            return false;
        }
        let elapsed_ms = current_timestamp_ms().saturating_sub(self.created_at);
        elapsed_ms >= self.ttl_seconds.saturating_mul(1000)
    }
}

/// Collection of access rules with priority-based matching
#[derive(Clone)]
pub struct RuleSet {
    rules: Arc<RwLock<Vec<AccessRule>>>,
}

impl RuleSet {
    /// Create a new empty RuleSet
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Add or replace a rule and re-sort by priority.
    pub fn add(&self, rule: AccessRule) {
        let mut rules = self.rules.write().unwrap();
        rules.retain(|r| r.rule_id != rule.rule_id);
        rules.push(rule);
        self.sort_rules(&mut rules);
    }

    /// Remove a rule by ID
    pub fn remove(&self, rule_id: u32) {
        let mut rules = self.rules.write().unwrap();
        rules.retain(|r| r.rule_id != rule_id);
    }

    /// Find best matching rule for process path
    /// Returns the action of the first matching rule (highest priority wins)
    /// Only considers enabled rules
    /// Default action is ALLOW if no rule matches
    pub fn match_rule(&self, process_path: &str) -> RuleAction {
        let rules = self.rules.read().unwrap();

        for rule in rules.iter() {
            if !rule.enabled {
                continue;
            }
            if rule.is_expired() {
                continue;
            }
            if rule.matches(process_path) && !rule.process_path.is_empty() {
                return rule.action;
            }
        }

        // Default action: ALLOW (whitelist approach, like original)
        RuleAction::Allow
    }

    /// Get all rules
    pub fn get_rules(&self) -> Vec<AccessRule> {
        self.rules.read().unwrap().clone()
    }

    /// Get rule count
    pub fn len(&self) -> usize {
        self.rules.read().unwrap().len()
    }

    /// Check if ruleset is empty
    pub fn is_empty(&self) -> bool {
        self.rules.read().unwrap().is_empty()
    }

    /// Clear all rules
    pub fn clear(&self) {
        let mut rules = self.rules.write().unwrap();
        rules.clear();
    }

    /// Sort rules by rule_id (0 = highest priority)
    fn sort_rules(&self, rules: &mut Vec<AccessRule>) {
        rules.sort_by_key(|r| r.rule_id);
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level interface for rule management
pub struct RuleEngine {
    rule_set: RuleSet,
    /// Optional callback for WFP filter management
    wfp_callbacks: Option<Box<dyn WfpFilterCallbacks>>,
}

impl RuleEngine {
    /// Create a new independent RuleEngine.
    pub fn new() -> Self {
        Self {
            rule_set: RuleSet::new(),
            wfp_callbacks: None,
        }
    }

    /// Create a RuleEngine backed by the process-wide rule set.
    /// The egui widgets query `get_rule_set()`, so the application uses this
    /// constructor to keep table filters, persistence and WFP sync on one source
    /// of truth. Tests can still use `new()` for isolated rule sets.
    pub fn global() -> Self {
        Self {
            rule_set: get_rule_set().clone(),
            wfp_callbacks: None,
        }
    }

    /// Set WFP filter callbacks (called when rules change)
    pub fn set_wfp_callbacks(&mut self, callbacks: Box<dyn WfpFilterCallbacks>) {
        self.wfp_callbacks = Some(callbacks);
    }

    /// Add a rule to the engine and create WFP filter
    pub fn add_rule(&self, rule: AccessRule, wfp_filter_id: Option<u32>) {
        self.rule_set.add(rule.clone());
        // Notify WFP callbacks if filter was created
        if let Some(ref callbacks) = self.wfp_callbacks {
            if let Some(filter_id) = wfp_filter_id {
                callbacks.on_rule_added(&rule, filter_id);
            }
        }
    }

    /// Remove a rule by ID and remove its WFP filter
    pub fn remove_rule(&self, rule_id: u32) {
        let rule = self
            .rule_set
            .get_rules()
            .into_iter()
            .find(|r| r.rule_id == rule_id)
            .map(|r| r.clone());
        self.rule_set.remove(rule_id);
        // Notify WFP callbacks
        if let Some(ref callbacks) = self.wfp_callbacks {
            if let Some(ref r) = rule {
                callbacks.on_rule_removed(r);
            }
        }
    }

    /// Evaluate a process path against all rules
    pub fn evaluate(&self, process_path: &str) -> RuleAction {
        self.rule_set.match_rule(process_path)
    }

    /// Clear all rules and remove all WFP filters
    pub fn clear_rules(&self) {
        let rules = self.rule_set.get_rules();
        self.rule_set.clear();
        // Notify WFP callbacks for each removed rule
        if let Some(ref callbacks) = self.wfp_callbacks {
            for rule in &rules {
                callbacks.on_rule_removed(rule);
            }
        }
    }

    /// Toggle a rule's enabled state and update WFP filter
    pub fn toggle_rule_enabled(&self, rule_id: u32) -> Option<AccessRule> {
        let rule = self
            .rule_set
            .get_rules()
            .into_iter()
            .find(|r| r.rule_id == rule_id)
            .map(|r| r.clone());
        if let Some(mut r) = rule {
            r.enabled = !r.enabled;
            self.rule_set.add(r.clone());
            // Notify WFP callbacks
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

    /// Get all rules (convenience)
    pub fn get_rules(&self) -> Vec<AccessRule> {
        self.rule_set.get_rules()
    }

    /// Save rules to disk (persistence)
    pub fn save_rules(&self) -> Result<(), std::io::Error> {
        let rules = self.rule_set.get_rules();
        let store = crate::core::rule_store::get_rule_store();
        store.save(&rules)
    }

    /// Load rules from disk and add to engine
    pub fn load_rules(&self) -> Vec<AccessRule> {
        let store = crate::core::rule_store::get_rule_store();
        let rules = store.load();
        for rule in &rules {
            self.rule_set.add(rule.clone());
        }
        tracing::info!("[RuleEngine] Loaded {} rules from disk", rules.len());
        rules
    }

    /// Get rules that match a given process path (for rule filtering)
    pub fn get_matching_rules(&self, process_path: &str) -> Vec<AccessRule> {
        self.rule_set
            .get_rules()
            .into_iter()
            .filter(|r| {
                process_path
                    .to_lowercase()
                    .contains(&r.process_path.to_lowercase())
            })
            .collect()
    }

    /// Get rules that match a given PID (by resolving process name)
    pub fn get_rules_for_pid(&self, pid: u32) -> Vec<AccessRule> {
        let process_name = crate::core::resolve_process_name(pid);
        self.get_matching_rules(&process_name)
    }

    /// Get a rule by ID (for rule filtering)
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

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
static RULE_SET_INSTANCE: LazyLock<RuleSet> = LazyLock::new(RuleSet::new);

/// Get the singleton RuleSet instance
pub fn get_rule_set() -> &'static RuleSet {
    &RULE_SET_INSTANCE
}

/// Clear the singleton RuleSet instance (for testing)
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

        // FIX: This now correctly matches because we use process_path.contains(&self.process_path)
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
    fn test_rule_priority() {
        let engine = RuleEngine::new();
        // Lower rule_id = higher priority
        engine.add_rule(AccessRule::new(2, "chrome.exe", RuleAction::Allow), None);
        engine.add_rule(AccessRule::new(1, "chrome.exe", RuleAction::Block), None);

        // Rule with ID 1 should take precedence
        assert_eq!(engine.evaluate("chrome.exe"), RuleAction::Block);
    }

    #[test]
    fn test_substring_matching() {
        let engine = RuleEngine::new();
        engine.add_rule(AccessRule::new(1, "chrome", RuleAction::Block), None);

        // Should match full path containing "chrome"
        assert_eq!(
            engine.evaluate(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            RuleAction::Block
        );
    }

    #[test]
    fn test_default_allow() {
        let engine = RuleEngine::new();

        // No rules, default should be Allow
        assert_eq!(engine.evaluate("anything.exe"), RuleAction::Allow);
    }

    #[test]
    fn test_disabled_rule_ignored() {
        let engine = RuleEngine::new();
        let mut rule = AccessRule::new(1, "notepad.exe", RuleAction::Block);
        rule.enabled = false;
        engine.add_rule(rule, None);

        // Disabled rule should be ignored, default is Allow
        assert_eq!(
            engine.evaluate(r"C:\Windows\System32\notepad.exe"),
            RuleAction::Allow
        );
    }

    #[test]
    fn test_new_with_direction() {
        let engine = RuleEngine::new();
        let rule = AccessRule::new_with_direction(
            1,
            "notepad.exe",
            RuleAction::Block,
            RuleDirection::Outbound,
        );

        assert_eq!(rule.direction, RuleDirection::Outbound);
        assert_eq!(rule.action, RuleAction::Block);
        assert!(rule.enabled);
        assert!(!rule.temporary);

        engine.add_rule(rule, None);
        assert_eq!(
            engine.evaluate(r"C:\Windows\System32\notepad.exe"),
            RuleAction::Block
        );
    }
}
