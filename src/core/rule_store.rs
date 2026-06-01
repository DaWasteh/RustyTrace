/// Rule Store - Persistent storage for access rules
///
/// Handles saving and loading rules to/from a TOML file.
/// Rules are persisted across application restarts.
use crate::core::AccessRule;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Stored rules file name
const RULES_FILE: &str = "rules.toml";

/// Get the rules file path (in config directory)
pub fn rules_path() -> PathBuf {
    let mut path = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push("rustytrace");
    path.push(RULES_FILE);
    path
}

/// Rule Store - Persistent rule storage
pub struct RuleStore {
    path: PathBuf,
}

impl RuleStore {
    /// Create a new RuleStore with the default config path
    pub fn new() -> Self {
        Self { path: rules_path() }
    }

    /// Create a RuleStore with a custom path (for testing)
    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    /// Load rules from disk
    pub fn load(&self) -> Vec<AccessRule> {
        if !self.path.exists() {
            tracing::info!("[RuleStore] No rules file found at {:?}", self.path);
            return Vec::new();
        }

        match fs::read_to_string(&self.path) {
            Ok(content) => match toml::from_str::<RulesFile>(&content) {
                Ok(store) => {
                    tracing::info!(
                        "[RuleStore] Loaded {} rules from {:?}",
                        store.rules.len(),
                        self.path
                    );
                    store.rules
                }
                Err(e) => {
                    tracing::error!("[RuleStore] Failed to parse rules file: {}", e);
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::error!("[RuleStore] Failed to read rules file: {}", e);
                Vec::new()
            }
        }
    }

    /// Save rules to disk
    pub fn save(&self, rules: &[AccessRule]) -> Result<(), std::io::Error> {
        // Create directory if it doesn't exist
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let store = RulesFile {
            rules: rules.to_vec(),
            saved_at: chrono::Utc::now(),
        };

        let content = toml::to_string_pretty(&store)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

        fs::write(&self.path, content)?;
        tracing::info!("[RuleStore] Saved {} rules to {:?}", rules.len(), self.path);
        Ok(())
    }
}

/// Rules file format (TOML serializable)
#[derive(Debug, Serialize, Deserialize)]
struct RulesFile {
    rules: Vec<AccessRule>,
    saved_at: chrono::DateTime<chrono::Utc>,
}

impl Default for RuleStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Global singleton for rule persistence
static RULE_STORE: LazyLock<RuleStore> = LazyLock::new(RuleStore::new);

/// Get the global RuleStore instance
pub fn get_rule_store() -> &'static RuleStore {
    &RULE_STORE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RuleAction, RuleDirection};

    #[test]
    fn test_rules_path() {
        let path = rules_path();
        assert!(path.file_name().unwrap() == RULES_FILE);
    }

    #[test]
    fn test_roundtrip() {
        let store = RuleStore::with_path(PathBuf::from("/tmp/rustytrace_test_rules.toml"));

        let rules = vec![
            AccessRule::new_with_direction(
                0,
                "notepad.exe",
                RuleAction::Block,
                RuleDirection::Outbound,
            ),
            AccessRule::new_with_direction(1, "chrome.exe", RuleAction::Allow, RuleDirection::Both),
        ];

        store.save(&rules).unwrap();
        let loaded = store.load();

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].process_path, "notepad.exe");
        assert_eq!(loaded[0].action, RuleAction::Block);
        assert_eq!(loaded[1].process_path, "chrome.exe");
        assert_eq!(loaded[1].action, RuleAction::Allow);

        // Cleanup
        let _ = fs::remove_file(&store.path);
    }
}
