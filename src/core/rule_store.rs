/// Rule Store - Persistent storage for access rules
///
/// Handles saving and loading rules to/from a TOML file.
/// Rules are persisted atomically across application restarts.
use crate::core::AccessRule;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

const RULES_FILE: &str = "rules.toml";

/// Get the rules file path (in OS config directory).
pub fn rules_path() -> PathBuf {
    let mut path = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push("rustytrace");
    path.push(RULES_FILE);
    path
}

/// Persistent TOML rule store.
pub struct RuleStore {
    path: PathBuf,
}

impl RuleStore {
    pub fn new() -> Self {
        Self { path: rules_path() }
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Load rules from disk.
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
                    let bak = self.path.with_extension("toml.corrupt.bak");
                    if let Err(be) = fs::copy(&self.path, &bak) {
                        tracing::warn!("[RuleStore] Could not back up corrupt rules file: {be}");
                    } else {
                        tracing::warn!("[RuleStore] Backed up corrupt rules file to {:?}", bak);
                    }
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::error!("[RuleStore] Failed to read rules file: {}", e);
                Vec::new()
            }
        }
    }

    /// Save rules to disk (write to temp file then rename for crash safety).
    pub fn save(&self, rules: &[AccessRule]) -> Result<(), std::io::Error> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let store = RulesFile {
            schema_version: 2,
            rules: rules.to_vec(),
            saved_at: chrono::Utc::now(),
        };

        let content = toml::to_string_pretty(&store)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

        let tmp = self.path.with_extension("toml.tmp");
        fs::write(&tmp, &content)?;
        if fs::rename(&tmp, &self.path).is_err() {
            // Fallback on Windows if rename collides
            fs::write(&self.path, &content)?;
            let _ = fs::remove_file(&tmp);
        }
        tracing::info!("[RuleStore] Saved {} rules to {:?}", rules.len(), self.path);
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RulesFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    rules: Vec<AccessRule>,
    saved_at: chrono::DateTime<chrono::Utc>,
}

fn default_schema_version() -> u32 {
    1
}

impl Default for RuleStore {
    fn default() -> Self {
        Self::new()
    }
}

static RULE_STORE: LazyLock<RuleStore> = LazyLock::new(RuleStore::new);

pub fn get_rule_store() -> &'static RuleStore {
    &RULE_STORE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RuleAction, RuleDirection, RuleProtocol};

    #[test]
    fn test_rules_path() {
        let path = rules_path();
        assert_eq!(path.file_name().unwrap(), RULES_FILE);
    }

    #[test]
    fn test_roundtrip() {
        let temp_path = std::env::temp_dir().join(format!(
            "rustytrace_test_rules_{}.toml",
            uuid::Uuid::new_v4()
        ));
        let store = RuleStore::with_path(temp_path.clone());

        let mut r1 = AccessRule::new_app_ip(
            1,
            r"C:\Windows\System32\curl.exe",
            "curl.exe",
            "1.1.1.1/32",
            RuleAction::Block,
            RuleDirection::Outbound,
            Some(300),
        );
        r1.remote_port = Some(443);
        r1.protocol = RuleProtocol::Tcp;
        r1.note = "Temp block Cloudflare".to_string();

        let r2 = AccessRule::new_with_direction(
            2,
            "chrome.exe",
            RuleAction::Allow,
            RuleDirection::Both,
        );

        store.save(&[r1, r2]).unwrap();
        let loaded = store.load();

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].process_name, "curl.exe");
        assert_eq!(loaded[0].remote_ip.as_deref(), Some("1.1.1.1/32"));
        assert_eq!(loaded[0].remote_port, Some(443));
        assert_eq!(loaded[0].protocol, RuleProtocol::Tcp);
        assert!(loaded[0].temporary);
        assert!(loaded[0].expires_at.is_some());
        assert_eq!(loaded[1].process_path, "chrome.exe");
        assert_eq!(loaded[1].action, RuleAction::Allow);

        let _ = fs::remove_file(&temp_path);
    }
}
