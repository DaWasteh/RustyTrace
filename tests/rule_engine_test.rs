/// Integration tests for the RuleEngine module
///
/// Tests cover:
/// - Basic rule matching (substring matching)
/// - Rule priority (lower rule_id = higher priority)
/// - Default ALLOW action
/// - Rule removal
/// - Empty ruleset behavior
/// - TTL (stub - rules never expire in MVP)
use rustytrace::core::{AccessRule, RuleEngine};
use rustytrace::RuleAction;

// ── Basic Matching ───────────────────────────────────────────────────

#[test]
fn test_block_rule_matches_full_path() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);

    assert_eq!(
        engine.evaluate(r"C:\Windows\System32\notepad.exe"),
        RuleAction::Block
    );
}

#[test]
fn test_block_rule_matches_substring() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "chrome", RuleAction::Block), None);

    assert_eq!(
        engine.evaluate(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        RuleAction::Block
    );
}

#[test]
fn test_no_match_returns_default_allow() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);

    // calc.exe is not blocked
    assert_eq!(
        engine.evaluate(r"C:\Windows\System32\calc.exe"),
        RuleAction::Allow
    );
}

#[test]
fn test_empty_ruleset_allows_everything() {
    let engine = RuleEngine::new();
    assert_eq!(engine.evaluate("anything.exe"), RuleAction::Allow);
}

// ── Priority ─────────────────────────────────────────────────────────

#[test]
fn test_lower_rule_id_has_higher_priority() {
    let engine = RuleEngine::new();

    // Add allow rule first (higher ID = lower priority)
    engine.add_rule(AccessRule::new(2, "chrome.exe", RuleAction::Allow), None);
    // Add block rule second (lower ID = higher priority)
    engine.add_rule(AccessRule::new(1, "chrome.exe", RuleAction::Block), None);

    assert_eq!(engine.evaluate("chrome.exe"), RuleAction::Block);
}

#[test]
fn test_multiple_rules_different_processes() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);
    engine.add_rule(AccessRule::new(2, "chrome.exe", RuleAction::Allow), None);

    assert_eq!(
        engine.evaluate(r"C:\Windows\System32\notepad.exe"),
        RuleAction::Block
    );
    assert_eq!(
        engine.evaluate(r"C:\Program Files\Chrome\chrome.exe"),
        RuleAction::Allow
    );
}

// ── Rule Removal ─────────────────────────────────────────────────────

#[test]
fn test_remove_rule() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);

    // Rule is active
    assert_eq!(
        engine.evaluate(r"C:\Windows\System32\notepad.exe"),
        RuleAction::Block
    );

    // Remove rule
    engine.remove_rule(1);

    // Now should default to Allow
    assert_eq!(
        engine.evaluate(r"C:\Windows\System32\notepad.exe"),
        RuleAction::Allow
    );
}

#[test]
fn test_remove_nonexistent_rule_does_not_panic() {
    let engine = RuleEngine::new();
    // Should not panic
    engine.remove_rule(999);
    assert_eq!(engine.evaluate("test.exe"), RuleAction::Allow);
}

// ── Clear Rules ──────────────────────────────────────────────────────

#[test]
fn test_clear_rules() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "notepad.exe", RuleAction::Block), None);
    engine.add_rule(AccessRule::new(2, "chrome.exe", RuleAction::Block), None);

    assert_eq!(engine.get_rules().len(), 2);

    engine.clear_rules();
    assert_eq!(engine.get_rules().len(), 0);
    assert_eq!(engine.evaluate("notepad.exe"), RuleAction::Allow);
}

// ── Rule Properties ──────────────────────────────────────────────────

#[test]
fn test_rule_has_creation_timestamp() {
    let rule = AccessRule::new(1, "test.exe", RuleAction::Block);
    assert!(rule.created_at > 0, "created_at should be positive");
}

#[test]
fn test_rule_default_ttl() {
    let rule = AccessRule::new(1, "test.exe", RuleAction::Block);
    assert_eq!(rule.ttl_seconds, 600, "Default TTL should be 600 seconds");
    assert!(!rule.temporary, "Default temporary should be false");
}

#[test]
fn test_temporary_rule_expires_after_ttl() {
    let rule = AccessRule {
        rule_id: 1,
        process_path: "test.exe".to_string(),
        action: RuleAction::Block,
        direction: Default::default(),
        enabled: true,
        temporary: true,
        ttl_seconds: 60,
        created_at: 0, // Old timestamp
        ..AccessRule::default()
    };

    assert!(rule.is_expired(), "Temporary rules should expire after TTL");
}

// ── Edge Cases ───────────────────────────────────────────────────────

#[test]
fn test_empty_process_path_does_not_match() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "", RuleAction::Block), None);

    // Empty process_path should not match anything
    assert_eq!(engine.evaluate("anything.exe"), RuleAction::Allow);
}

#[test]
fn test_case_sensitive_matching() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "Notepad.exe", RuleAction::Block), None);

    // Rust string matching is case-sensitive
    assert_eq!(engine.evaluate("notepad.exe"), RuleAction::Allow);
    assert_eq!(engine.evaluate("Notepad.exe"), RuleAction::Block);
}

#[test]
fn test_get_rules_returns_copy() {
    let engine = RuleEngine::new();
    engine.add_rule(AccessRule::new(1, "test.exe", RuleAction::Block), None);

    let rules = engine.get_rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].process_path, "test.exe");
}
