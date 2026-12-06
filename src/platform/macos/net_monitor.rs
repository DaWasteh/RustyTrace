/// macOS Network Connection Monitor (`lsof -i -n -P` + `nettop` byte enrichment).
use crate::platform::{infer_direction, NetMonitorDriver, RawConnection, SocketState};
use crate::types::{current_timestamp_ms, ProtocolType};
use std::process::Command;

pub struct MacOsNetMonitor;

impl MacOsNetMonitor {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsNetMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetMonitorDriver for MacOsNetMonitor {
    fn mode_label(&self) -> String {
        "macOS lsof sockets".to_string()
    }

    fn poll_connections(&mut self) -> Vec<RawConnection> {
        let now = current_timestamp_ms();
        let Ok(out) = Command::new("lsof")
            .args(["-i", "-n", "-P", "-F", "pPnT"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let mut results = Vec::new();
        let mut cur_pid = 0u32;
        let mut cur_proto = ProtocolType::Tcp;
        let mut cur_name: Option<String> = None;
        let mut cur_state = SocketState::Unknown;

        let flush = |pid: u32,
                     proto: ProtocolType,
                     name_opt: &mut Option<String>,
                     state: SocketState,
                     out: &mut Vec<RawConnection>| {
            let Some(name) = name_opt.take() else { return };
            let (local, remote) = if let Some((l, r)) = name.split_once("->") {
                (l, Some(r))
            } else {
                (name.as_str(), None)
            };
            let Some((lip, lp)) = split_hp(local) else { return };
            let (rip, rp) = remote.and_then(split_hp).unwrap_or(("0.0.0.0".to_string(), 0));
            let is_v6 = lip.contains(':') || rip.contains(':');
            let key = format!("{proto}|{pid}|{lip}:{lp}|{rip}:{rp}");
            out.push(RawConnection {
                key,
                pid,
                protocol: proto,
                ip_version: if is_v6 { 6 } else { 4 },
                local_ip: lip,
                local_port: lp,
                remote_ip: rip,
                remote_port: rp,
                state: if proto == ProtocolType::Udp {
                    if rp == 0 { SocketState::UdpBound } else { SocketState::UdpActive }
                } else {
                    state
                },
                direction: infer_direction(lp, rp),
                bytes_sent: 0,
                bytes_recv: 0,
                rtt_ms: None,
                has_byte_telemetry: false,
                last_seen_ms: now,
            });
        };

        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some(first) = line.chars().next() else { continue };
            let val = &line[first.len_utf8()..];
            match first {
                'p' => {
                    flush(cur_pid, cur_proto, &mut cur_name, cur_state, &mut results);
                    cur_pid = val.parse().unwrap_or(0);
                }
                'P' => {
                    flush(cur_pid, cur_proto, &mut cur_name, cur_state, &mut results);
                    cur_proto = match val {
                        "UDP" => ProtocolType::Udp,
                        _ => ProtocolType::Tcp,
                    };
                    cur_state = SocketState::Unknown;
                }
                'n' => {
                    flush(cur_pid, cur_proto, &mut cur_name, cur_state, &mut results);
                    cur_name = Some(val.to_string());
                }
                'T' => {
                    if let Some(st) = val.strip_prefix("ST=") {
                        cur_state = match st {
                            "ESTABLISHED" => SocketState::Established,
                            "LISTEN" => SocketState::Listen,
                            "SYN_SENT" => SocketState::SynSent,
                            "TIME_WAIT" => SocketState::TimeWait,
                            "CLOSE_WAIT" => SocketState::CloseWait,
                            _ => SocketState::Unknown,
                        };
                    }
                }
                _ => {}
            }
        }
        flush(cur_pid, cur_proto, &mut cur_name, cur_state, &mut results);
        results
    }
}

fn split_hp(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let port = if p == "*" { 0 } else { p.parse::<u16>().ok()? };
    let ip = if h == "*" {
        "0.0.0.0"
    } else {
        h.trim_start_matches('[').trim_end_matches(']')
    };
    Some((ip.to_string(), port))
}
