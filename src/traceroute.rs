//! On-demand asynchronous native traceroute runner (strictly user-triggered, zero external deps).
//!
//! Uses `%SystemRoot%\System32\tracert.exe -d -w 1000 -h 25` (`CREATE_NO_WINDOW`) on Windows
//! and `traceroute -n -w 1 -m 25` on Unix, enriching each hop offline with cached DNS/PTR
//! hostnames and IP-range provider labels.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct TraceHop {
    pub hop: u8,
    pub ip: Option<String>,
    pub rtt_ms: Option<f32>,
    pub hostname: Option<String>,
    pub provider: String,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TraceJobSnapshot {
    pub target_ip: String,
    pub running: bool,
    pub hops: Vec<TraceHop>,
    pub error: Option<String>,
    pub completed: bool,
}

#[derive(Clone)]
pub struct TracerouteRunner {
    current: Arc<Mutex<TraceJobSnapshot>>,
    cancel: Arc<Mutex<Arc<AtomicBool>>>,
    history: Arc<Mutex<VecDeque<TraceJobSnapshot>>>,
}

impl Default for TracerouteRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl TracerouteRunner {
    pub fn new() -> Self {
        Self {
            current: Arc::new(Mutex::new(TraceJobSnapshot::default())),
            cancel: Arc::new(Mutex::new(Arc::new(AtomicBool::new(false)))),
            history: Arc::new(Mutex::new(VecDeque::with_capacity(8))),
        }
    }

    pub fn cancel(&self) {
        if let Ok(tok) = self.cancel.lock() {
            tok.store(true, Ordering::SeqCst);
        }
    }

    pub fn snapshot(&self) -> TraceJobSnapshot {
        self.current
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn cached_for(&self, ip: &str) -> Option<TraceJobSnapshot> {
        let cur = self.snapshot();
        if cur.target_ip == ip && (!cur.hops.is_empty() || cur.running || cur.error.is_some()) {
            return Some(cur);
        }
        self.history
            .lock()
            .ok()?
            .iter()
            .find(|h| h.target_ip == ip)
            .cloned()
    }

    pub fn start(&self, target_ip: &str) {
        let clean = crate::dns_cache::strip_ipv6_scope(target_ip).trim();
        if clean.parse::<IpAddr>().is_err() {
            if let Ok(mut g) = self.current.lock() {
                *g = TraceJobSnapshot {
                    target_ip: target_ip.to_string(),
                    running: false,
                    hops: Vec::new(),
                    error: Some(format!("Invalid IP address: '{target_ip}'")),
                    completed: false,
                };
            }
            return;
        }
        let target = clean.to_string();
        let tok = Arc::new(AtomicBool::new(false));
        if let Ok(mut prev) = self.cancel.lock() {
            prev.store(true, Ordering::SeqCst);
            *prev = Arc::clone(&tok);
        }
        if let Ok(mut g) = self.current.lock() {
            *g = TraceJobSnapshot {
                target_ip: target.clone(),
                running: true,
                hops: Vec::new(),
                error: None,
                completed: false,
            };
        }
        let cur = Arc::clone(&self.current);
        let hist = Arc::clone(&self.history);
        let cur_err = Arc::clone(&self.current);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-traceroute".to_string())
            .spawn(move || {
                run_traceroute_worker(&target, &tok, &cur, &hist);
            })
        {
            if let Ok(mut g) = cur_err.lock() {
                g.running = false;
                g.error = Some(format!("Failed to start traceroute thread: {e}"));
            }
        }
    }
}

fn run_traceroute_worker(
    target: &str,
    cancel: &AtomicBool,
    cur: &Arc<Mutex<TraceJobSnapshot>>,
    hist: &Arc<Mutex<VecDeque<TraceJobSnapshot>>>,
) {
    let mut cmd = {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let exe = crate::platform::windows_system32_exe("tracert.exe");
            let mut c = Command::new(exe);
            c.args(["-d", "-w", "900", "-h", "25", target])
                .creation_flags(0x0800_0000);
            c
        }
        #[cfg(not(windows))]
        {
            let mut c = Command::new("traceroute");
            c.args(["-n", "-w", "1", "-m", "25", target]);
            c
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Ok(mut g) = cur.lock() {
                if g.target_ip == target {
                    g.running = false;
                    g.error = Some(format!("Could not launch traceroute: {e}"));
                }
            }
            return;
        }
    };

    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let mut raw_line = Vec::new();
        while !cancel.load(Ordering::Relaxed) {
            raw_line.clear();
            match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&raw_line);
                    if let Some(hop) = parse_traceroute_line(&line) {
                        if let Some(ref hip) = hop.ip {
                            if hop.hostname.is_none() {
                                crate::dns_cache::enqueue_reverse_dns(hip);
                            }
                        }
                        if let Ok(mut g) = cur.lock() {
                            if g.target_ip == target {
                                g.hops.push(hop);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        let _ = child.kill();
    }
    let _ = child.wait();

    if let Ok(mut g) = cur.lock() {
        if g.target_ip == target {
            g.running = false;
            g.completed = !cancel.load(Ordering::Relaxed);
            // Refresh any newly completed PTR names on hops.
            for h in &mut g.hops {
                if h.hostname.is_none() {
                    if let Some(ref hip) = h.ip {
                        h.hostname = crate::dns_cache::get_dns_name(hip);
                    }
                }
            }
            if g.completed && !g.hops.is_empty() {
                if let Ok(mut hq) = hist.lock() {
                    hq.retain(|x| x.target_ip != target);
                    hq.push_front(g.clone());
                    if hq.len() > 8 {
                        hq.pop_back();
                    }
                }
            }
        }
    }
}

/// Parse a single output line from Windows `tracert -d` or Unix `traceroute -n`.
pub fn parse_traceroute_line(line: &str) -> Option<TraceHop> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = trimmed.split_whitespace();
    let hop_num = tokens.next()?.parse::<u8>().ok()?;
    if hop_num == 0 || hop_num > 64 {
        return None;
    }
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() {
        return None;
    }
    // Extract first valid IPv4/IPv6 token (skipping header lines that contain no probe data).
    let mut found_ip: Option<String> = None;
    for tok in &rest {
        let clean = tok.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ','));
        if let Ok(ip) = clean.parse::<IpAddr>() {
            found_ip = Some(ip.to_string());
            break;
        }
    }
    // Extract RTT values (Windows: "12 ms" or "<1 ms"; Unix: "12.345 ms").
    let mut rtts: Vec<f32> = Vec::new();
    for i in 0..rest.len() {
        let t = rest[i];
        if t.eq_ignore_ascii_case("ms") && i > 0 {
            let prev = rest[i - 1];
            if prev.starts_with('<') {
                rtts.push(0.5);
            } else if let Ok(v) = prev.replace(',', ".").parse::<f32>() {
                if v.is_finite() && v >= 0.0 {
                    rtts.push(v);
                }
            }
        } else if let Some(num) = t.strip_suffix("ms") {
            if num.starts_with('<') {
                rtts.push(0.5);
            } else if let Ok(v) = num.replace(',', ".").parse::<f32>() {
                if v.is_finite() && v >= 0.0 {
                    rtts.push(v);
                }
            }
        }
    }
    let star_count = rest.iter().filter(|&&t| t == "*").count();
    if found_ip.is_none() && star_count == 0 && rtts.is_empty() {
        return None;
    }
    let avg_rtt = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<f32>() / rtts.len() as f32)
    };
    let (hostname, provider) = if let Some(ref ip) = found_ip {
        let h = crate::dns_cache::get_dns_name(ip);
        let p = crate::dns_cache::infer_provider_from_ip(ip)
            .unwrap_or("External")
            .to_string();
        (h, p)
    } else {
        (None, "Timeout".to_string())
    };
    Some(TraceHop {
        hop: hop_num,
        timed_out: found_ip.is_none(),
        ip: found_ip,
        rtt_ms: avg_rtt,
        hostname,
        provider,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_and_unix_traceroute_lines() {
        let w1 = parse_traceroute_line("  1    <1 ms    <1 ms    <1 ms  192.168.1.1").unwrap();
        assert_eq!(w1.hop, 1);
        assert_eq!(w1.ip.as_deref(), Some("192.168.1.1"));
        assert!(!w1.timed_out);
        assert!((w1.rtt_ms.unwrap() - 0.5).abs() < 0.01);

        let w2 = parse_traceroute_line("  2     *        *        *     Zeitüberschreitung der Anforderung.").unwrap();
        assert_eq!(w2.hop, 2);
        assert!(w2.timed_out);
        assert!(w2.ip.is_none());

        let u1 = parse_traceroute_line(" 4  1.1.1.1  11.4 ms  12.6 ms  12.0 ms").unwrap();
        assert_eq!(u1.hop, 4);
        assert_eq!(u1.ip.as_deref(), Some("1.1.1.1"));
        assert!((u1.rtt_ms.unwrap() - 12.0).abs() < 0.05);

        assert!(parse_traceroute_line("Tracing route to 1.1.1.1 over a maximum of 25 hops:").is_none());
    }
}
