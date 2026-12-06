/// Linux (Ubuntu) Firewall Driver using native `nftables` (`inet rustytrace`) + cgroup v2!
///
/// Features:
/// - Dedicated table `inet rustytrace` with `output` & `input` filter chains (never mutates UFW/Docker chains!)
/// - **True per-application + per-IP blocking on Ubuntu 22.04/24.04+** via `socket cgroupv2 level <N> "<path>"`:
///   - Detects existing isolated systemd app scopes (`app-*.scope`, `snap.*.scope`, `*.service`)
///   - Or moves matching running PIDs into `/sys/fs/cgroup/rustytrace.slice/rule_<id>.scope` when cgroup v2 writable
///   - Falls back honestly to `HostWideIp` if cgroup v2 per-app isolation cannot be attached
/// - Supports permanent rules (exported to `/etc/rustytrace/nftables.nft` or config dir) & temporary TTL rules
/// - Immediate termination of active TCP connections via `ss -K`
use crate::core::firewall::{
    EnforcementScope, FirewallBackendSummary, InstalledRuleHandle, RuleEnforcementState,
};
use crate::core::rule_engine::{AccessRule, IpTarget};
use crate::platform::FirewallDriver;
use crate::types::{RuleAction, RuleDirection};
use std::net::IpAddr;
use std::process::Command;

const NFT_TABLE: &str = "rustytrace";

pub struct LinuxNftFirewall {
    elevated: bool,
    nft_available: bool,
    cgroup_v2_available: bool,
    status_detail: String,
}

impl LinuxNftFirewall {
    pub fn new() -> Self {
        let elevated = crate::winmanifest::is_elevated();
        let nft_available = Command::new("nft")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let cgroup_v2_available = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        Self {
            elevated,
            nft_available,
            cgroup_v2_available,
            status_detail: if !nft_available {
                "Install `nftables` (`sudo apt install nftables`) to enable blocking on Ubuntu"
                    .to_string()
            } else if !elevated {
                "Run with root / pkexec (click Elevate) to enable nftables blocking".to_string()
            } else {
                "Initializing nftables...".to_string()
            },
        }
    }

    fn run_nft(args: &[&str]) -> Result<String, String> {
        let out = Command::new("nft")
            .args(args)
            .output()
            .map_err(|e| format!("Failed to execute `nft`: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    fn ensure_table_and_chains() -> Result<(), String> {
        let script = format!(
            "add table inet {t}\n\
             add chain inet {t} output {{ type filter hook output priority -10; policy accept; }}\n\
             add chain inet {t} input {{ type filter hook input priority -10; policy accept; }}\n",
            t = NFT_TABLE
        );
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn nft: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(script.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// Find matching PIDs for a rule's application pattern.
    fn find_matching_pids(pattern: &str) -> Vec<u32> {
        let pat = pattern.trim().to_lowercase();
        if pat.is_empty() || pat == "*" {
            return Vec::new();
        }
        crate::core::process_info::enumerate_processes()
            .into_iter()
            .filter(|p| {
                p.name.to_lowercase() == pat
                    || p.path.to_lowercase() == pat
                    || p.path.to_lowercase().ends_with(&format!("/{pat}"))
            })
            .map(|p| p.pid)
            .collect()
    }

    /// Resolve or create a dedicated cgroup v2 path relative to `/sys/fs/cgroup`.
    fn attach_cgroup_v2(rule_id: u32, pids: &[u32]) -> Option<(String, usize)> {
        if pids.is_empty() {
            return None;
        }
        // 1. Prefer an existing isolated systemd app scope if all PIDs already share it.
        let mut scopes = Vec::new();
        for &pid in pids {
            if let Ok(cg) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                if let Some(line) = cg.lines().find(|l| l.starts_with("0::/")) {
                    let rel = line.trim_start_matches("0::/").trim().to_string();
                    if (rel.contains("/app-") || rel.contains("/snap.") || rel.ends_with(".service"))
                        && !rel.contains("session-")
                    {
                        scopes.push(rel);
                    }
                }
            }
        }
        scopes.sort();
        scopes.dedup();
        if scopes.len() == 1 {
            let rel = scopes.remove(0);
            let level = rel.split('/').filter(|s| !s.is_empty()).count();
            if level > 0 {
                return Some((rel, level));
            }
        }

        // 2. Otherwise move matching PIDs into a dedicated RustyTrace cgroup v2 leaf.
        let rel = format!("rustytrace.slice/rule_{rule_id}");
        let dir = format!("/sys/fs/cgroup/{rel}");
        if std::fs::create_dir_all(&dir).is_ok() {
            let procs_file = format!("{dir}/cgroup.procs");
            let mut moved_any = false;
            for &pid in pids {
                if std::fs::write(&procs_file, format!("{pid}\n")).is_ok() {
                    moved_any = true;
                }
            }
            if moved_any {
                return Some((rel, 2));
            }
        }
        None
    }

    fn is_safe_cgroup_path(path: &str) -> bool {
        !path.is_empty()
            && path.len() <= 512
            && !path.chars().any(|c| {
                c.is_control() || matches!(c, '"' | '\\' | ';' | '{' | '}' | '#' | '$' | '`')
            })
    }

    fn build_expr(
        rule: &AccessRule,
        chain: &str,
        target: Option<IpTarget>,
        cgroup: Option<&(String, usize)>,
    ) -> Option<String> {
        let mut parts = Vec::new();
        if chain == "output" {
            if let Some((path, level)) = cgroup {
                if !Self::is_safe_cgroup_path(path) {
                    return None;
                }
                parts.push(format!("socket cgroupv2 level {level} \"{path}\""));
            }
        }
        let addr_dir = if chain == "output" { "daddr" } else { "saddr" };
        if let Some(t) = target {
            match t {
                IpTarget::V4 { .. } => parts.push(format!("ip {addr_dir} {}", t.to_canonical())),
                IpTarget::V6 { .. } => parts.push(format!("ip6 {addr_dir} {}", t.to_canonical())),
            }
        }
        let proto_kw = match rule.protocol {
            crate::types::RuleProtocol::Tcp => Some("tcp"),
            crate::types::RuleProtocol::Udp => Some("udp"),
            crate::types::RuleProtocol::Icmp => Some("icmp"),
            crate::types::RuleProtocol::IcmpV6 => Some("icmpv6"),
            crate::types::RuleProtocol::Any => None,
        };
        if let Some(port_start) = rule.remote_port {
            let port_dir = if chain == "output" { "dport" } else { "sport" };
            let p_spec = match rule.remote_port_end {
                Some(end) if end > port_start => format!("{port_start}-{end}"),
                _ => port_start.to_string(),
            };
            match proto_kw {
                Some("tcp") => parts.push(format!("tcp {port_dir} {p_spec}")),
                Some("udp") => parts.push(format!("udp {port_dir} {p_spec}")),
                _ => parts.push(format!("meta l4proto {{ tcp, udp }} th {port_dir} {p_spec}")),
            }
        } else if let Some(pk) = proto_kw {
            parts.push(format!("meta l4proto {pk}"));
        }
        // Never emit a bare `drop` / `accept` rule without at least one selector condition.
        if parts.is_empty() {
            return None;
        }
        let verdict = match rule.action {
            RuleAction::Block => "drop",
            RuleAction::Allow => "accept",
        };
        parts.push(format!(
            "{verdict} comment \"rustytrace_rule_{}\"",
            rule.rule_id
        ));
        Some(parts.join(" "))
    }

    fn parse_handle_from_echo(stdout: &str) -> Option<u64> {
        let pos = stdout.rfind("# handle ")?;
        stdout[pos + 9..]
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    }

    fn save_persistent_snapshot(&self) {
        if let Ok(dump) = Self::run_nft(&["list", "table", "inet", NFT_TABLE]) {
            let dir = std::path::Path::new("/etc/rustytrace");
            if std::fs::create_dir_all(dir).is_ok() {
                let _ = std::fs::write(dir.join("nftables.nft"), dump);
            }
        }
    }
}

impl Default for LinuxNftFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallDriver for LinuxNftFirewall {
    fn initialize(&mut self) -> Result<String, String> {
        if !self.nft_available {
            return Ok(self.status_detail.clone());
        }
        if !self.elevated {
            return Ok(self.status_detail.clone());
        }
        Self::ensure_table_and_chains()?;
        self.status_detail = if self.cgroup_v2_available {
            "nftables (`inet rustytrace`) + cgroup v2 per-app blocking ready".to_string()
        } else {
            "nftables (`inet rustytrace`) active (cgroup v2 absent — host-wide IP scope)".to_string()
        };
        Ok(self.status_detail.clone())
    }

    fn summary(&self) -> FirewallBackendSummary {
        FirewallBackendSummary {
            backend_name: "Linux nftables + cgroup v2".to_string(),
            elevated: self.elevated,
            available: self.elevated && self.nft_available,
            per_app_supported: self.cgroup_v2_available,
            persistent_supported: true,
            active_kernel_filters: 0,
            status_detail: self.status_detail.clone(),
        }
    }

    fn apply_rule(
        &mut self,
        rule: &AccessRule,
        extra_domain_ips: &[IpAddr],
    ) -> Result<InstalledRuleHandle, String> {
        Self::ensure_table_and_chains()?;

        if rule.has_remote_ip() && rule.parsed_ip_target().is_none() {
            return Err(format!(
                "Invalid remote IP/CIDR target '{}'",
                rule.remote_ip.as_deref().unwrap_or("")
            ));
        }

        let mut cgroup_match = None;
        let scope = if rule.is_global_app() {
            EnforcementScope::HostWideIp {
                reason: "Global rule (all apps)".to_string(),
            }
        } else if self.cgroup_v2_available {
            let pids = Self::find_matching_pids(&rule.process_path);
            if pids.is_empty() && !rule.has_remote_ip() && extra_domain_ips.is_empty() {
                return Ok(InstalledRuleHandle {
                    state: Some(RuleEnforcementState::PendingAppPath {
                        hint: format!("Waiting for '{}' to start so cgroup v2 can attach", rule.process_path),
                    }),
                    ..Default::default()
                });
            }
            if let Some(cg) = Self::attach_cgroup_v2(rule.rule_id, &pids) {
                cgroup_match = Some(cg);
                EnforcementScope::PerAppCgroupNft
            } else if rule.has_remote_ip() || !extra_domain_ips.is_empty() {
                EnforcementScope::HostWideIp {
                    reason: "Process not running or cgroup v2 unassignable — enforced host-wide for IP".to_string(),
                }
            } else {
                return Ok(InstalledRuleHandle {
                    state: Some(RuleEnforcementState::PendingAppPath {
                        hint: format!("Waiting for running PID of '{}' for cgroup v2", rule.process_path),
                    }),
                    ..Default::default()
                });
            }
        } else if rule.has_remote_ip() || !extra_domain_ips.is_empty() || rule.remote_port.is_some() {
            EnforcementScope::HostWideIp {
                reason: "Kernel cgroup v2 unavailable — enforced host-wide for IP".to_string(),
            }
        } else {
            return Err(
                "Per-app rule without IP/port requires cgroup v2 on Linux".to_string()
            );
        };

        let mut targets: Vec<Option<IpTarget>> = Vec::new();
        if let Some(t) = rule.parsed_ip_target() {
            targets.push(Some(t));
        }
        for &ip in extra_domain_ips {
            let t = match ip {
                IpAddr::V4(v4) => IpTarget::V4 { addr: v4, prefix: 32 },
                IpAddr::V6(v6) => IpTarget::V6 { addr: v6, prefix: 128 },
            };
            if !targets.contains(&Some(t)) {
                targets.push(Some(t));
            }
        }
        if targets.is_empty() {
            targets.push(None);
        }

        let mut chains = Vec::new();
        if matches!(rule.direction, RuleDirection::Outbound | RuleDirection::Both) {
            chains.push("output");
        }
        if matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both) {
            chains.push("input");
        }

        let mut nft_handles: Vec<(String, u64)> = Vec::new();
        let mut resolved = Vec::new();
        for chain in chains {
            // `socket cgroupv2` is only valid on output; never emit a host-wide input drop
            // for an app-only rule with no IP/port filter.
            if chain == "input"
                && cgroup_match.is_some()
                && targets == [None]
                && rule.remote_port.is_none()
                && rule.protocol == crate::types::RuleProtocol::Any
            {
                continue;
            }
            for &tgt in &targets {
                let Some(expr) = Self::build_expr(rule, chain, tgt, cgroup_match.as_ref()) else {
                    for (ch, h) in &nft_handles {
                        let _ = Self::run_nft(&[&format!("delete rule inet {NFT_TABLE} {ch} handle {h}")]);
                    }
                    return Err("Refusing to install unsafe/unconditioned nftables rule".to_string());
                };
                let full_cmd = format!("add rule inet {NFT_TABLE} {chain} {expr}");
                let out = match Self::run_nft(&["--echo", "--handle", &full_cmd]) {
                    Ok(o) => o,
                    Err(e) => {
                        for (ch, h) in &nft_handles {
                            let _ = Self::run_nft(&[&format!(
                                "delete rule inet {NFT_TABLE} {ch} handle {h}"
                            )]);
                        }
                        return Err(e);
                    }
                };
                if let Some(h) = Self::parse_handle_from_echo(&out) {
                    nft_handles.push((chain.to_string(), h));
                }
                resolved.push(
                    tgt.map(|t| t.to_canonical())
                        .unwrap_or_else(|| "ALL".to_string()),
                );
            }
        }
        if nft_handles.is_empty() {
            return Err(
                "nftables cannot enforce inbound-only per-app rules without an IP/port filter"
                    .to_string(),
            );
        }

        if !rule.temporary {
            self.save_persistent_snapshot();
        }

        Ok(InstalledRuleHandle {
            state: Some(RuleEnforcementState::Active {
                backend: "nftables".to_string(),
                scope,
                filter_count: nft_handles.len().max(1),
                persistent: !rule.temporary,
                resolved_targets: resolved,
            }),
            nft_handles,
            cgroup_path: cgroup_match.map(|(p, _)| p),
            ..Default::default()
        })
    }

    fn remove_rule(&mut self, _rule_id: u32, handle: &InstalledRuleHandle) -> Result<(), String> {
        for (chain, h) in &handle.nft_handles {
            let h_str = h.to_string();
            let _ = Self::run_nft(&["delete", "rule", "inet", NFT_TABLE, chain, "handle", &h_str]);
        }
        self.save_persistent_snapshot();
        Ok(())
    }

    fn purge_all_rustytrace_filters(&mut self) -> Result<usize, String> {
        let count = self.count_installed_filters().unwrap_or(0);
        let _ = Self::run_nft(&["flush", "table", "inet", NFT_TABLE]);
        self.save_persistent_snapshot();
        Ok(count)
    }

    fn count_installed_filters(&self) -> Result<usize, String> {
        let out = Self::run_nft(&["-a", "list", "table", "inet", NFT_TABLE])?;
        Ok(out
            .lines()
            .filter(|l| l.contains("rustytrace_rule_"))
            .count())
    }

    fn kill_matching_connections(&self, rule: &AccessRule) -> usize {
        let Some(target) = rule.parsed_ip_target() else {
            return 0;
        };
        let mut args = vec!["-K".to_string(), "dst".to_string(), target.to_canonical()];
        if let Some(port) = rule.remote_port {
            args.push("dport".to_string());
            args.push("=".to_string());
            args.push(port.to_string());
        }
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match Command::new("ss").args(&arg_refs).output() {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.starts_with("Netid") && !l.trim().is_empty())
                .count(),
            _ => 0,
        }
    }

    fn kill_single_tcp(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Result<(), String> {
        let out = Command::new("ss")
            .args([
                "-K",
                "src",
                local_ip,
                "sport",
                "=",
                &local_port.to_string(),
                "dst",
                remote_ip,
                "dport",
                "=",
                &remote_port.to_string(),
            ])
            .output()
            .map_err(|e| format!("Failed to run `ss -K`: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}
