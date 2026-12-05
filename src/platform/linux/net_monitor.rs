/// Linux (Ubuntu) Network Connection Monitor Driver
///
/// Combines `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` socket inode mapping
/// with `ss -tinH` (`bytes_sent`, `bytes_received`, `rtt`) for real kernel TCP byte counters & RTT!
use crate::platform::{infer_direction, NetMonitorDriver, RawConnection, SocketState};
use crate::types::{current_timestamp_ms, ProtocolType};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;

#[derive(Default, Clone, Copy)]
struct SsStats {
    bytes_sent: u64,
    bytes_recv: u64,
    rtt_ms: Option<f32>,
}

pub struct LinuxNetMonitor {
    has_ss: bool,
}

impl LinuxNetMonitor {
    pub fn new() -> Self {
        let has_ss = Command::new("ss")
            .arg("-V")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        Self { has_ss }
    }

    /// Map socket inode -> owning PID by scanning `/proc/<pid>/fd`.
    fn build_inode_pid_map() -> HashMap<u64, u32> {
        let mut map = HashMap::with_capacity(512);
        let Ok(proc_dir) = std::fs::read_dir("/proc") else {
            return map;
        };
        for entry in proc_dir.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = std::fs::read_dir(fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    if let Some(s) = target.to_str() {
                        if let Some(rest) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                            if let Ok(inode) = rest.parse::<u64>() {
                                map.entry(inode).or_insert(pid);
                            }
                        }
                    }
                }
            }
        }
        map
    }

    /// Parse `ss -tinH` for per-socket `bytes_sent`, `bytes_received`, and `rtt`.
    fn poll_ss_tcp_stats(&self) -> HashMap<(String, u16, String, u16), SsStats> {
        let mut map = HashMap::new();
        if !self.has_ss {
            return map;
        }
        let Ok(out) = Command::new("ss").args(["-tinH"]).output() else {
            return map;
        };
        if !out.status.success() {
            return map;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut current_key: Option<(String, u16, String, u16)> = None;

        for line in text.lines() {
            if !line.starts_with(char::is_whitespace) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    if let (Some((lip, lp)), Some((rip, rp))) =
                        (split_host_port(cols[3]), split_host_port(cols[4]))
                    {
                        current_key = Some((lip, lp, rip, rp));
                    } else {
                        current_key = None;
                    }
                }
            } else if let Some(ref key) = current_key {
                let mut st = SsStats::default();
                for tok in line.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("bytes_sent:") {
                        st.bytes_sent = v.parse().unwrap_or(0);
                    } else if let Some(v) = tok.strip_prefix("bytes_acked:") {
                        if st.bytes_sent == 0 {
                            st.bytes_sent = v.parse().unwrap_or(0);
                        }
                    } else if let Some(v) = tok.strip_prefix("bytes_received:") {
                        st.bytes_recv = v.parse().unwrap_or(0);
                    } else if let Some(v) = tok.strip_prefix("rtt:") {
                        if let Some(rtt_part) = v.split('/').next() {
                            st.rtt_ms = rtt_part.parse::<f32>().ok();
                        }
                    }
                }
                map.insert(key.clone(), st);
            }
        }
        map
    }

    fn parse_proc_file(
        path: &str,
        proto: ProtocolType,
        is_v6: bool,
        inodes: &HashMap<u64, u32>,
        ss_stats: &HashMap<(String, u16, String, u16), SsStats>,
        now: u64,
        out: &mut Vec<RawConnection>,
    ) {
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((lip, lport)) = parse_proc_addr(cols[1], is_v6) else {
                continue;
            };
            let Some((rip, rport)) = parse_proc_addr(cols[2], is_v6) else {
                continue;
            };
            let st_hex = u8::from_str_radix(cols[3], 16).unwrap_or(0);
            let inode = cols[9].parse::<u64>().unwrap_or(0);
            let pid = inodes.get(&inode).copied().unwrap_or(0);
            let state = if proto == ProtocolType::Tcp {
                map_linux_tcp_state(st_hex)
            } else if rport == 0 {
                SocketState::UdpBound
            } else {
                SocketState::UdpActive
            };

            let (tx, rx, rtt, has_tel) = if proto == ProtocolType::Tcp {
                if let Some(s) = ss_stats.get(&(lip.clone(), lport, rip.clone(), rport)) {
                    (s.bytes_sent, s.bytes_recv, s.rtt_ms, s.bytes_sent > 0 || s.bytes_recv > 0 || s.rtt_ms.is_some())
                } else {
                    (0, 0, None, false)
                }
            } else {
                (0, 0, None, false)
            };

            let tag = match (proto, is_v6) {
                (ProtocolType::Tcp, false) => "TCP4",
                (ProtocolType::Tcp, true) => "TCP6",
                (ProtocolType::Udp, false) => "UDP4",
                (_, true) => "UDP6",
                _ => "NET",
            };
            let key = format!("{tag}|{pid}|{lip}:{lport}|{rip}:{rport}");
            out.push(RawConnection {
                key,
                pid,
                protocol: proto,
                ip_version: if is_v6 { 6 } else { 4 },
                local_ip: lip,
                local_port: lport,
                remote_ip: rip,
                remote_port: rport,
                state,
                direction: infer_direction(lport, rport),
                bytes_sent: tx,
                bytes_recv: rx,
                rtt_ms: rtt,
                has_byte_telemetry: has_tel,
                last_seen_ms: now,
            });
        }
    }
}

impl Default for LinuxNetMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetMonitorDriver for LinuxNetMonitor {
    fn mode_label(&self) -> String {
        if self.has_ss {
            "/proc/net + ss tcp_info (bytes & RTT)".to_string()
        } else {
            "/proc/net sockets".to_string()
        }
    }

    fn poll_connections(&mut self) -> Vec<RawConnection> {
        let now = current_timestamp_ms();
        let inodes = Self::build_inode_pid_map();
        let ss_stats = self.poll_ss_tcp_stats();
        let mut out = Vec::with_capacity(256);
        Self::parse_proc_file("/proc/net/tcp", ProtocolType::Tcp, false, &inodes, &ss_stats, now, &mut out);
        Self::parse_proc_file("/proc/net/tcp6", ProtocolType::Tcp, true, &inodes, &ss_stats, now, &mut out);
        Self::parse_proc_file("/proc/net/udp", ProtocolType::Udp, false, &inodes, &ss_stats, now, &mut out);
        Self::parse_proc_file("/proc/net/udp6", ProtocolType::Udp, true, &inodes, &ss_stats, now, &mut out);
        out
    }
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    let (host, port_str) = s.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()
        .unwrap_or(host);
    Some((clean.to_string(), port))
}

fn parse_proc_addr(hex: &str, is_v6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        Some((ip.to_string(), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((Ipv6Addr::from(bytes).to_string(), port))
    }
}

fn map_linux_tcp_state(st: u8) -> SocketState {
    match st {
        0x01 => SocketState::Established,
        0x02 => SocketState::SynSent,
        0x03 => SocketState::SynRecv,
        0x04 => SocketState::FinWait1,
        0x05 => SocketState::FinWait2,
        0x06 => SocketState::TimeWait,
        0x07 => SocketState::Close,
        0x08 => SocketState::CloseWait,
        0x09 => SocketState::LastAck,
        0x0A => SocketState::Listen,
        0x0B => SocketState::Closing,
        _ => SocketState::Unknown,
    }
}
