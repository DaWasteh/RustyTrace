//! Persistent per-process CPU affinity & SMT/HT rules (`affinity_rules.json`).
//!
//! Feature inspired by freak288 (`nextscript`): select CPU cores per process, toggle
//! SMT/HT off (`PhysicalOnly` = real physical cores only), and optionally persist the
//! rule so RustyTrace automatically reapplies it whenever the process restarts.

use crate::config::AppConfig;
use crate::tricorder::telemetry::CpuTopology;
use crate::types::current_timestamp_ms;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// CPU affinity policy reusable across live process rules and delayed autostart entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AffinityPreset {
    /// Inherit OS default affinity (all allowed logical CPUs).
    #[default]
    All,
    /// Disable SMT / Hyper-Threading: one primary thread per real physical core.
    PhysicalOnly,
    /// Hybrid CPUs: all logical threads on Performance (P) cores.
    PCoresOnly,
    /// Hybrid CPUs with HT: primary physical threads on Performance (P) cores only.
    PCoresPhysicalOnly,
    /// Hybrid CPUs: all Efficiency (E) cores.
    ECoresOnly,
    /// Explicit 64-bit group-0 logical CPU bitmask.
    Custom { mask: u64 },
}

impl AffinityPreset {
    /// Resolve this preset to a concrete non-zero affinity bitmask clamped to `sys_mask`.
    /// Returns `None` for `AffinityPreset::All` (no restriction needed).
    pub fn resolve_mask(&self, topo: &CpuTopology, sys_mask: u64) -> Option<u64> {
        let eff_sys = if sys_mask != 0 {
            sys_mask
        } else {
            topo.all_logical_mask()
        };
        let raw = match *self {
            AffinityPreset::All => return None,
            AffinityPreset::PhysicalOnly => topo.physical_primary_mask(),
            AffinityPreset::PCoresOnly => {
                if topo.is_hybrid {
                    topo.p_core_all_mask()
                } else {
                    topo.all_logical_mask()
                }
            }
            AffinityPreset::PCoresPhysicalOnly => {
                if topo.is_hybrid {
                    topo.p_core_physical_mask()
                } else {
                    topo.physical_primary_mask()
                }
            }
            AffinityPreset::ECoresOnly => {
                if topo.is_hybrid {
                    topo.e_core_mask()
                } else {
                    topo.all_logical_mask()
                }
            }
            AffinityPreset::Custom { mask } => mask,
        };
        let clamped = raw & eff_sys;
        (clamped != 0).then_some(clamped)
    }

    /// Infer the most semantic preset matching a concrete `mask` on `topo`.
    pub fn from_mask(mask: u64, sys_mask: u64, topo: &CpuTopology) -> Self {
        let eff_sys = if sys_mask != 0 {
            sys_mask
        } else {
            topo.all_logical_mask()
        };
        let eff = mask & eff_sys;
        if eff == 0 || eff == eff_sys {
            return AffinityPreset::All;
        }
        let has_smt = (topo.smt_sibling_mask() & eff_sys) != 0;
        let phys = topo.physical_primary_mask() & eff_sys;
        if has_smt && eff == phys && phys != 0 {
            return AffinityPreset::PhysicalOnly;
        }
        if topo.is_hybrid {
            let p_all = topo.p_core_all_mask() & eff_sys;
            let p_phys = topo.p_core_physical_mask() & eff_sys;
            let e_all = topo.e_core_mask() & eff_sys;
            if has_smt && eff == p_phys && p_phys != 0 && p_phys != p_all {
                return AffinityPreset::PCoresPhysicalOnly;
            }
            if eff == p_all && p_all != 0 {
                return AffinityPreset::PCoresOnly;
            }
            if eff == e_all && e_all != 0 {
                return AffinityPreset::ECoresOnly;
            }
        }
        AffinityPreset::Custom { mask: eff }
    }

    /// Compact badge label for table rows and inspector pills.
    pub fn short_label(&self, topo: &CpuTopology) -> String {
        let smt = topo.smt_label();
        match *self {
            AffinityPreset::All => "Default".to_string(),
            AffinityPreset::PhysicalOnly => format!("NO {smt}"),
            AffinityPreset::PCoresOnly => "P-CORES".to_string(),
            AffinityPreset::PCoresPhysicalOnly => format!("P · NO {smt}"),
            AffinityPreset::ECoresOnly => "E-CORES".to_string(),
            AffinityPreset::Custom { mask } => {
                if topo.has_smt_in_group0() && (mask & topo.smt_sibling_mask()) == 0 {
                    format!("0x{mask:X} · NO {smt}")
                } else {
                    format!("0x{mask:X}")
                }
            }
        }
    }

    /// Full label for combo boxes and modal summaries.
    pub fn full_label(&self, topo: &CpuTopology) -> String {
        let smt = topo.smt_label();
        match *self {
            AffinityPreset::All => "System Default (All Cores)".to_string(),
            AffinityPreset::PhysicalOnly => {
                if topo.has_smt_in_group0() {
                    format!(
                        "Physical Cores Only (No {smt} · {}C)",
                        topo.physical_primary_mask().count_ones()
                    )
                } else {
                    format!("Physical Cores Only (No {smt} · all real)")
                }
            }
            AffinityPreset::PCoresOnly => {
                format!("P-Cores Only ({}T)", topo.p_core_all_mask().count_ones())
            }
            AffinityPreset::PCoresPhysicalOnly => format!(
                "P-Cores · Physical Only (No {smt} · {}C)",
                topo.p_core_physical_mask().count_ones()
            ),
            AffinityPreset::ECoresOnly => {
                format!("E-Cores Only ({}C)", topo.e_core_mask().count_ones())
            }
            AffinityPreset::Custom { mask } => {
                format!("Custom Mask (0x{mask:X} · {}T)", mask.count_ones())
            }
        }
    }

    pub fn is_default(&self) -> bool {
        matches!(self, AffinityPreset::All)
    }
}

/// One saved auto-apply CPU affinity rule keyed by lowercased process name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAffinityRule {
    pub process_key: String,
    pub display_name: String,
    pub preset: AffinityPreset,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AffinityRulesFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    rules: Vec<SavedAffinityRule>,
}

fn default_schema_version() -> u32 {
    1
}

/// Normalize a process executable name for case-insensitive matching.
pub fn normalize_process_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// Atomic JSON store for saved per-process CPU affinity rules.
#[derive(Debug, Clone)]
pub struct AffinityRuleStore {
    path: PathBuf,
    rules: Vec<SavedAffinityRule>,
}

impl AffinityRuleStore {
    pub fn default_path() -> PathBuf {
        AppConfig::config_dir().join("affinity_rules.json")
    }

    pub fn load_default() -> Self {
        Self::load_from(Self::default_path())
    }

    pub fn load_from(path: PathBuf) -> Self {
        let mut rules = Vec::new();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<AffinityRulesFile>(&raw) {
                for mut r in parsed.rules {
                    r.process_key = normalize_process_key(if r.process_key.is_empty() {
                        &r.display_name
                    } else {
                        &r.process_key
                    });
                    if r.process_key.is_empty() {
                        continue;
                    }
                    if r.display_name.trim().is_empty() {
                        r.display_name = r.process_key.clone();
                    }
                    if let AffinityPreset::Custom { mask: 0 } = r.preset {
                        continue;
                    }
                    if let Some(existing) =
                        rules.iter_mut().find(|e: &&mut SavedAffinityRule| e.process_key == r.process_key)
                    {
                        *existing = r;
                    } else {
                        rules.push(r);
                    }
                }
            }
        }
        rules.sort_by(|a, b| a.process_key.cmp(&b.process_key));
        Self { path, rules }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn all(&self) -> &[SavedAffinityRule] {
        &self.rules
    }

    pub fn get(&self, process_name: &str) -> Option<&SavedAffinityRule> {
        let key = normalize_process_key(process_name);
        self.rules.iter().find(|r| r.process_key == key)
    }

    pub fn upsert(
        &mut self,
        display_name: &str,
        preset: AffinityPreset,
    ) -> Result<SavedAffinityRule, String> {
        let key = normalize_process_key(display_name);
        if key.is_empty() {
            return Err("Process name cannot be empty".to_string());
        }
        if matches!(preset, AffinityPreset::Custom { mask: 0 }) {
            return Err("Affinity mask must include at least one CPU core".to_string());
        }
        let entry = SavedAffinityRule {
            process_key: key.clone(),
            display_name: display_name.trim().to_string(),
            preset,
            enabled: true,
            updated_at_ms: current_timestamp_ms(),
        };
        if let Some(existing) = self.rules.iter_mut().find(|r| r.process_key == key) {
            *existing = entry.clone();
        } else {
            self.rules.push(entry.clone());
            self.rules.sort_by(|a, b| a.process_key.cmp(&b.process_key));
        }
        self.save()?;
        Ok(entry)
    }

    pub fn remove(&mut self, process_name: &str) -> Result<bool, String> {
        let key = normalize_process_key(process_name);
        let before = self.rules.len();
        self.rules.retain(|r| r.process_key != key);
        let removed = self.rules.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
        }
        let payload = AffinityRulesFile {
            schema_version: 1,
            rules: self.rules.clone(),
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("Failed to serialize affinity rules: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, &json).is_ok() {
            if std::fs::rename(&tmp, &self.path).is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&tmp);
        }
        std::fs::write(&self.path, json)
            .map_err(|e| format!("Failed to save '{}': {e}", self.path.display()))
    }
}
