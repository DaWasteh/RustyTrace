/// macOS Firewall Driver using `pfctl` anchor `com.rustytrace` (Prio 4).
///
/// NOTE: On macOS, true kernel per-application socket filtering requires a signed Apple
/// NetworkExtension System Extension. `pfctl` reliably blocks individual IPv4/IPv6 addresses,
/// CIDRs, ports, and protocols at the kernel level, and we honestly report `HostWideIp` scope.
use crate::core::firewall::{
    EnforcementScope, FirewallBackendSummary, InstalledRuleHandle, RuleEnforcementState,
};
use crate::core::rule_engine::{AccessRule, IpTarget};
use crate::platform::FirewallDriver;
use crate::types::{RuleAction, RuleDirection};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Command;

const PF_ANCHOR: &str = "com.rustytrace";

pub struct MacOsPfFirewall {
    elevated: bool,
    pf_lines: BTreeMap<u32, Vec<String>>,
    status_detail: String,
}

impl MacOsPfFirewall {
    pub fn new() -> Self {
        let elevated = crate::winmanifest::is_elevated();
        Self {
            elevated,
            pf_lines: BTreeMap::new(),
            status_detail: if elevated {
                "macOS pf anchor ready (host-wide IP/port scope)".to_string()
            } else {
                "Run with administrator privileges (click Elevate) for pf blocking".to_string()
            },
        }
    }

    fn reload_anchor(&self) -> Result<(), String> {
        let mut script = String::new();
        for lines in self.pf_lines.values() {
            for l in lines {
                script.push_str(l);
                script.push('\n');
            }
        }
        let mut child = Command::new("pfctl")
            .args(["-a", PF_ANCHOR, "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn pfctl: {e}"))?;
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
}

impl Default for MacOsPfFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallDriver for MacOsPfFirewall {
    fn initialize(&mut self) -> Result<String, String> {
        if self.elevated {
            let _ = Command::new("pfctl").args(["-E"]).output();
        }
        Ok(self.status_detail.clone())
    }

    fn summary(&self) -> FirewallBackendSummary {
        FirewallBackendSummary {
            backend_name: "macOS Packet Filter (pf)".to_string(),
            elevated: self.elevated,
            available: self.elevated,
            per_app_supported: false,
            persistent_supported: false,
            active_kernel_filters: self.pf_lines.values().map(Vec::len).sum(),
            status_detail: self.status_detail.clone(),
        }
    }

    fn apply_rule(
        &mut self,
        rule: &AccessRule,
        extra_domain_ips: &[IpAddr],
    ) -> Result<InstalledRuleHandle, String> {
        let mut targets = Vec::new();
        if let Some(t) = rule.parsed_ip_target() {
            targets.push(t);
        }
        for &ip in extra_domain_ips {
            targets.push(match ip {
                IpAddr::V4(v4) => IpTarget::V4 { addr: v4, prefix: 32 },
                IpAddr::V6(v6) => IpTarget::V6 { addr: v6, prefix: 128 },
            });
        }
        if targets.is_empty() {
            return Err(
                "macOS pf requires a target IP/CIDR or domain (per-app-only rules need Apple NetworkExtension)"
                    .to_string(),
            );
        }

        let verb = match rule.action {
            RuleAction::Block => "block drop",
            RuleAction::Allow => "pass",
        };
        let port_clause = match (rule.remote_port, rule.remote_port_end) {
            (Some(s), Some(e)) if e > s => format!(" port {s}:{e}"),
            (Some(p), _) => format!(" port {p}"),
            _ => String::new(),
        };
        let proto = match rule.protocol {
            crate::types::RuleProtocol::Tcp => "proto tcp ",
            crate::types::RuleProtocol::Udp => "proto udp ",
            crate::types::RuleProtocol::Icmp => "proto icmp ",
            crate::types::RuleProtocol::IcmpV6 => "proto icmp6 ",
            crate::types::RuleProtocol::Any if !port_clause.is_empty() => "proto { tcp, udp } ",
            crate::types::RuleProtocol::Any => "",
        };

        let mut lines = Vec::new();
        let mut resolved = Vec::new();
        for t in targets {
            let ip_s = t.to_canonical();
            resolved.push(ip_s.clone());
            if matches!(rule.direction, RuleDirection::Outbound | RuleDirection::Both) {
                lines.push(format!("{verb} out quick {proto}from any to {ip_s}{port_clause}"));
            }
            if matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both) {
                lines.push(format!("{verb} in quick {proto}from {ip_s}{port_clause} to any"));
            }
        }
        let count = lines.len();
        let prev = self.pf_lines.insert(rule.rule_id, lines);
        if let Err(err) = self.reload_anchor() {
            match prev {
                Some(old) => {
                    self.pf_lines.insert(rule.rule_id, old);
                }
                None => {
                    self.pf_lines.remove(&rule.rule_id);
                }
            }
            return Err(err);
        }

        Ok(InstalledRuleHandle {
            state: Some(RuleEnforcementState::Active {
                backend: "pfctl".to_string(),
                scope: EnforcementScope::HostWideIp {
                    reason: "macOS pf filters by IP/port host-wide".to_string(),
                },
                filter_count: count,
                persistent: false,
                resolved_targets: resolved,
            }),
            ..Default::default()
        })
    }

    fn remove_rule(&mut self, rule_id: u32, _handle: &InstalledRuleHandle) -> Result<(), String> {
        self.pf_lines.remove(&rule_id);
        self.reload_anchor()
    }

    fn purge_all_rustytrace_filters(&mut self) -> Result<usize, String> {
        let count = self.pf_lines.values().map(Vec::len).sum();
        self.pf_lines.clear();
        let _ = Command::new("pfctl").args(["-a", PF_ANCHOR, "-F", "rules"]).output();
        Ok(count)
    }

    fn count_installed_filters(&self) -> Result<usize, String> {
        Ok(self.pf_lines.values().map(Vec::len).sum())
    }

    fn kill_matching_connections(&self, rule: &AccessRule) -> usize {
        if let Some(t) = rule.parsed_ip_target() {
            let any_src = match t {
                IpTarget::V4 { .. } => "0.0.0.0/0",
                IpTarget::V6 { .. } => "::/0",
            };
            let ok = Command::new("pfctl")
                .args(["-k", any_src, "-k", &t.to_canonical()])
                .output()
                .is_ok_and(|o| o.status.success());
            usize::from(ok)
        } else {
            0
        }
    }

    fn kill_single_tcp(&self, local_ip: &str, _: u16, remote_ip: &str, _: u16) -> Result<(), String> {
        let out = Command::new("pfctl")
            .args(["-k", local_ip, "-k", remote_ip])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}
