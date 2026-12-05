//! Priority-tiered CPU package power aggregation and RAPL counter wrap-around logic.
//!
//! Direct Rust port of the Lean 4 formally verified specification
//! (`Tricorder/Power.lean`) from System Tricorder v2.7.9.

use std::collections::HashSet;

/// Normalize a Windows PDH Energy Meter instance name:
/// - strip trailing `#\d+` duplicate-instance suffix
/// - lowercase
/// - replace contiguous non-alphanumeric runs with `_` and trim edge `_`
pub fn normalize_pdh_power_name(raw_name: &str) -> String {
    let trimmed = raw_name.trim().to_ascii_lowercase();
    let without_suffix = strip_pdh_hash_suffix(&trimmed);
    let mut out = String::with_capacity(without_suffix.len());
    let mut prev_underscore = true;
    for b in without_suffix.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn strip_pdh_hash_suffix(s: &str) -> &str {
    if let Some(hash_idx) = s.rfind('#') {
        let suffix = &s[hash_idx + 1..];
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            return &s[..hash_idx];
        }
    }
    s
}

fn is_rapl_package_pkg(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("rapl_package") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix("_pkg") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_rapl_package_core(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("rapl_package") else {
        return false;
    };
    let Some((pkg_digits, core_part)) = rest.split_once("_core") else {
        return false;
    };
    if pkg_digits.is_empty() || !pkg_digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(core_digits) = core_part.strip_suffix("_core") else {
        return false;
    };
    !core_digits.is_empty() && core_digits.bytes().all(|b| b.is_ascii_digit())
}

/// Convert Windows Energy Meter `\Energy Meter(*)\Power` rows (milliwatts) to watts.
///
/// Mirrors `_cpu_package_power_from_pdh` / `Tricorder.Power.cpuPackagePowerMw`:
/// - Drops non-finite and `<= 0` readings.
/// - Deduplicates duplicate normalized instance names (e.g. `#1` PDH alias suffix) so one
///   physical domain is never double-counted.
/// - Evaluates 8 whole-package priority tiers in strict order and returns the sum (multi-socket)
///   of the FIRST non-empty tier, never adding aliases or PP0/DRAM/core subdomains.
/// - Falls back to summing `rapl_packageN_coreM_core` rows (AMD Ryzen systems lacking a PKG row).
pub fn cpu_package_power_from_pdh(rows: &[(String, f64)]) -> Option<f64> {
    let mut normalized: Vec<(String, f64)> = Vec::with_capacity(rows.len());
    let mut seen_names: HashSet<String> = HashSet::new();

    for (raw_name, raw_value) in rows {
        let value = *raw_value;
        if !value.is_finite() || value <= 0.0 {
            continue;
        }
        let name = normalize_pdh_power_name(raw_name);
        if name.is_empty() || !seen_names.insert(name.clone()) {
            continue;
        }
        normalized.push((name, value));
    }

    let tiers: &[fn(&str) -> bool] = &[
        is_rapl_package_pkg,
        |n| n == "current_socket_power",
        |n| n == "current_socket_energy",
        |n| n == "socket_power",
        |n| n == "cpu_package_power",
        |n| n == "cpu_power",
        |n| n == "apu_power",
        |n| n == "apu_energy",
    ];

    for matcher in tiers {
        let mut sum_mw = 0.0f64;
        let mut count = 0usize;
        for (name, val) in &normalized {
            if matcher(name) {
                sum_mw += *val;
                count += 1;
            }
        }
        if count > 0 {
            return Some(sum_mw / 1000.0);
        }
    }

    let mut core_sum_mw = 0.0f64;
    let mut core_count = 0usize;
    for (name, val) in &normalized {
        if is_rapl_package_core(name) {
            core_sum_mw += *val;
            core_count += 1;
        }
    }
    if core_count > 0 {
        Some(core_sum_mw / 1000.0)
    } else {
        None
    }
}

/// Return a non-negative RAPL microjoule delta handling counter wrap-around.
/// Mirrors `_linux_rapl_energy_delta` / `Tricorder.Power.linuxRaplEnergyDelta`.
pub fn linux_rapl_energy_delta(
    previous_uj: i128,
    current_uj: i128,
    max_range: Option<i128>,
) -> Option<i128> {
    if previous_uj < 0 || current_uj < 0 {
        return None;
    }
    let mut delta = current_uj - previous_uj;
    if delta < 0 {
        let range = max_range?;
        if range <= 0 {
            return None;
        }
        delta += range;
    }
    (delta >= 0).then_some(delta)
}
