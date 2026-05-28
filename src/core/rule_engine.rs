use crate::types::{current_timestamp_ms, RuleAction};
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

/// Access rule for process-based network filtering
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRule {
    /// Rule ID (lower = higher priority)
    pub rule_id: u32,
    /// Process path or substring to match
    pub process_path: String,
    /// Action to take
    pub action: RuleAction,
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
        // Production: actual elapsed time tracking needed
        false
    }
}

/// Collection of access rules with priority-based matching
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

    /// Add a rule and re-sort by priority
    pub fn add(&self, rule: AccessRule) {
        let mut rules = self.rules.write().unwrap();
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
    /// Default action is ALLOW if no rule matches
    pub fn match_rule(&self, process_path: &str) -> RuleAction {
        let rules = self.rules.read().unwrap();

        for rule in rules.iter() {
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
}

impl RuleEngine {
    /// Create a new RuleEngine
    pub fn new() -> Self {
        Self {
            rule_set: RuleSet::new(),
        }
    }

    /// Add a rule to the engine
    pub fn add_rule(&self, rule: AccessRule) {
        self.rule_set.add(rule);
    }

    /// Remove a rule by ID
    pub fn remove_rule(&self, rule_id: u32) {
        self.rule_set.remove(rule_id);
    }

    /// Evaluate a process path against all rules
    pub fn evaluate(&self, process_path: &str) -> RuleAction {
        self.rule_set.match_rule(process_path)
    }

    /// Get all rules
    pub fn get_rules(&self) -> Vec<AccessRule> {
        self.rule_set.get_rules()
    }

    /// Clear all rules
    pub fn clear_rules(&self) {
        self.rule_set.clear();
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
        engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block));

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
        engine.add_rule(AccessRule::new(2, "chrome.exe", RuleAction::Allow));
        engine.add_rule(AccessRule::new(1, "chrome.exe", RuleAction::Block));

        // Rule with ID 1 should take precedence
        assert_eq!(engine.evaluate("chrome.exe"), RuleAction::Block);
    }

    #[test]
    fn test_substring_matching() {
        let engine = RuleEngine::new();
        engine.add_rule(AccessRule::new(1, "chrome", RuleAction::Block));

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
}
