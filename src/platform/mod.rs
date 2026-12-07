/// Cross-platform OS abstraction layer (Windows Prio 0, Linux/Ubuntu Prio 1, macOS Prio 4).
use crate::core::firewall::{FirewallBackendSummary, InstalledRuleHandle};
use crate::core::rule_engine::AccessRule;
use crate::types::{Direction, EncryptionType, ProtocolType};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

/// TCP/UDP socket state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocketState {
    Established,
    Listen,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Closing,
    DeleteTcb,
    UdpActive,
    UdpBound,
    Closed,
    Unknown,
}

impl SocketState {
    pub fn label(self) -> &'static str {
        match self {
            SocketState::Established => "ESTABLISHED",
            SocketState::Listen => "LISTEN",
            SocketState::SynSent => "SYN_SENT",
            SocketState::SynRecv => "SYN_RECV",
            SocketState::FinWait1 => "FIN_WAIT1",
            SocketState::FinWait2 => "FIN_WAIT2",
            SocketState::TimeWait => "TIME_WAIT",
            SocketState::Close => "CLOSE",
            SocketState::CloseWait => "CLOSE_WAIT",
            SocketState::LastAck => "LAST_ACK",
            SocketState::Closing => "CLOSING",
            SocketState::DeleteTcb => "DELETE_TCB",
            SocketState::UdpActive => "UDP ACTIVE",
            SocketState::UdpBound => "UDP LISTEN",
            SocketState::Closed => "CLOSED",
            SocketState::Unknown => "UNKNOWN",
        }
    }

    pub fn is_listening(self) -> bool {
        matches!(self, SocketState::Listen | SocketState::UdpBound)
    }

    pub fn is_active(self) -> bool {
        !matches!(self, SocketState::Closed | SocketState::DeleteTcb)
    }
}

/// Real-time network socket / flow record sampled by OS backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawConnection {
    pub key: String,
    pub pid: u32,
    pub protocol: ProtocolType,
    pub ip_version: u8,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: SocketState,
    pub direction: Direction,
    /// Cumulative sent bytes for this connection/tuple (`None` if OS cannot report without elevation)
    pub bytes_sent: u64,
    /// Cumulative received bytes for this connection/tuple
    pub bytes_recv: u64,
    /// Smoothed round-trip time in milliseconds, when reported by TCP EStats / tcp_info
    pub rtt_ms: Option<f32>,
    /// True if byte counters come from kernel telemetry (ETW / EStats / tcp_info / nettop)
    pub has_byte_telemetry: bool,
    /// Last activity epoch ms (for ETW/UDP short-lived connections)
    pub last_seen_ms: u64,
}

/// Enriched live connection displayed across Dashboard, Graph, Connections, and Process Inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveConnection {
    pub key: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub protocol: ProtocolType,
    pub ip_version: u8,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub remote_domain: Option<String>,
    pub provider: String,
    pub is_local: bool,
    pub state: SocketState,
    pub direction: Direction,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub tx_rate_bps: f64,
    pub rx_rate_bps: f64,
    pub rtt_ms: Option<f32>,
    pub encryption: EncryptionType,
    pub has_byte_telemetry: bool,
    pub matched_rule_id: Option<u32>,
    pub matched_rule_action: Option<crate::types::RuleAction>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub dns_tag: Option<crate::types::DnsSecurityTag>,
    #[serde(default)]
    pub seen_count: u32,
    #[serde(default)]
    pub remote_aliases: Vec<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub active: bool,
}

/// CPU logical core class (P-Core vs E-Core for hybrid CPUs — TMOG signature!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoreKind {
    Performance,
    Efficiency,
    Standard,
}

impl CoreKind {
    pub fn short_label(self) -> &'static str {
        match self {
            CoreKind::Performance => "P",
            CoreKind::Efficiency => "E",
            CoreKind::Standard => "C",
        }
    }
}

/// Per-GPU real-time metric (multi-GPU first-class!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuMetric {
    pub id: String,
    pub index: usize,
    pub name: String,
    pub vendor: String,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub shared_used_bytes: u64,
    pub shared_total_bytes: u64,
    /// Utilization percentages (`None` when OS sensor unavailable — never fabricated!)
    pub utilization_pct: Option<f32>,
    pub engine_3d_pct: Option<f32>,
    pub engine_copy_pct: Option<f32>,
    pub engine_video_pct: Option<f32>,
    pub engine_compute_pct: Option<f32>,
    pub temperature_c: Option<f32>,
    pub luid_key: String,
}

/// OS background service entry (Windows SCM / Linux systemd / macOS launchctl).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub running: bool,
    pub startup_type: String,
    pub pid: Option<u32>,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

/// Startup application entry (Registry Run / Startup folder / XDG autostart / LaunchAgents).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub scope: String,
    pub enabled: bool,
    pub can_toggle: bool,
}

/// Installed application / package entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_date: String,
    pub size_kb: Option<u64>,
    pub install_location: String,
}

/// Active user session entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSession {
    pub username: String,
    pub domain: String,
    pub session_id: u32,
    pub session_name: String,
    pub state: String,
}

/// Physical storage drive & SMART health info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSmartInfo {
    pub device_id: String,
    pub model: String,
    pub serial: String,
    pub interface_type: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub health_status: String,
    pub temperature_c: Option<f32>,
    pub wear_pct: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
    pub smart_note: String,
}

/// Thermal sensor reading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalSensor {
    pub label: String,
    pub temp_c: Option<f32>,
    pub critical_c: Option<f32>,
    pub source: String,
}

/// AC / Battery power status.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PowerStatus {
    pub has_battery: bool,
    pub on_ac_power: Option<bool>,
    pub battery_percent: Option<u8>,
    pub battery_life_secs: Option<u32>,
    pub status_label: String,
}

/// OS-level memory commit, kernel pools, handles/threads & kernel-mode CPU %.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemPerfCounters {
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub system_cache_bytes: u64,
    #[serde(default)]
    pub standby_bytes: u64,
    #[serde(default)]
    pub modified_bytes: u64,
    #[serde(default)]
    pub free_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub handle_count: u32,
    pub thread_count: u32,
    pub process_count: u32,
    /// Privileged / kernel-mode CPU utilization (%) — `None` on first sample or unsupported OS.
    pub kernel_cpu_pct: Option<f32>,
}

/// Hardware physical disk counters (Windows PDH `\PhysicalDisk(*)`, Linux `/proc/diskstats`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhysicalDiskPerf {
    pub instance: String,
    pub read_bps: f64,
    pub write_bps: f64,
    pub active_pct: f32,
    pub queue_depth: f32,
    pub read_iops: f32,
    pub write_iops: f32,
}

/// Static hardware & OS properties (System Info page).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareInfo {
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub hostname: String,
    pub architecture: String,
    pub cpu_brand: String,
    pub cpu_sockets: usize,
    pub cpu_physical_cores: usize,
    pub cpu_logical_cores: usize,
    pub p_core_count: usize,
    pub e_core_count: usize,
    pub l1_cache_bytes: u64,
    pub l2_cache_bytes: u64,
    pub l3_cache_bytes: u64,
    pub total_memory_bytes: u64,
    pub total_swap_bytes: u64,
    pub motherboard: String,
    pub bios: String,
    pub network_telemetry_mode: String,
    pub firewall_backend: String,
}

/// Process priority classes cross-platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessPriority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl ProcessPriority {
    pub const ALL: &'static [ProcessPriority] = &[
        ProcessPriority::Idle,
        ProcessPriority::BelowNormal,
        ProcessPriority::Normal,
        ProcessPriority::AboveNormal,
        ProcessPriority::High,
        ProcessPriority::Realtime,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ProcessPriority::Idle => "Idle",
            ProcessPriority::BelowNormal => "Below Normal",
            ProcessPriority::Normal => "Normal",
            ProcessPriority::AboveNormal => "Above Normal",
            ProcessPriority::High => "High",
            ProcessPriority::Realtime => "Realtime",
        }
    }
}

/// Trait implemented by each OS firewall driver.
pub trait FirewallDriver: Send {
    fn initialize(&mut self) -> Result<String, String>;
    fn summary(&self) -> FirewallBackendSummary;
    fn apply_rule(
        &mut self,
        rule: &AccessRule,
        extra_domain_ips: &[IpAddr],
    ) -> Result<InstalledRuleHandle, String>;
    fn remove_rule(&mut self, rule_id: u32, handle: &InstalledRuleHandle) -> Result<(), String>;
    fn purge_all_rustytrace_filters(&mut self) -> Result<usize, String>;
    fn count_installed_filters(&self) -> Result<usize, String>;
    fn kill_matching_connections(&self, rule: &AccessRule) -> usize;
    fn kill_single_tcp(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Result<(), String>;
}

/// Trait implemented by each OS network connection monitor.
pub trait NetMonitorDriver: Send {
    fn mode_label(&self) -> String;
    fn poll_connections(&mut self) -> Vec<RawConnection>;
    fn etw_events_captured(&self) -> u64 {
        0
    }
}

/// Create the platform firewall driver.
pub fn create_firewall_driver() -> Box<dyn FirewallDriver> {
    #[cfg(windows)]
    {
        Box::new(windows::wfp_firewall::WindowsWfpFirewall::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::firewall::LinuxNftFirewall::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::firewall::MacOsPfFirewall::new())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Box::new(UnsupportedFirewall)
    }
}

/// Create the platform network connection monitor driver.
pub fn create_net_monitor() -> Box<dyn NetMonitorDriver> {
    #[cfg(windows)]
    {
        Box::new(windows::net_monitor::WindowsNetMonitor::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::net_monitor::LinuxNetMonitor::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::net_monitor::MacOsNetMonitor::new())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Box::new(UnsupportedNetMonitor)
    }
}

/// Detect per-logical-core topology (P-core vs E-core).
pub fn detect_core_topology(logical_count: usize) -> Vec<CoreKind> {
    #[cfg(windows)]
    {
        windows::system_info::detect_core_topology(logical_count)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::detect_core_topology(logical_count)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::detect_core_topology(logical_count)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        vec![CoreKind::Standard; logical_count]
    }
}

/// Detect per-logical-core topology plus **physical** `(p_core_count, e_core_count)`.
pub fn detect_core_topology_with_physical(
    logical_count: usize,
    physical_count: usize,
    cpu_brand: &str,
) -> (Vec<CoreKind>, usize, usize) {
    #[cfg(windows)]
    {
        let _ = physical_count;
        windows::system_info::detect_core_topology_with_physical(logical_count, cpu_brand)
    }
    #[cfg(not(windows))]
    {
        let _ = cpu_brand;
        let kinds = detect_core_topology(logical_count);
        let p_log = kinds.iter().filter(|&&k| k == CoreKind::Performance).count();
        let e_log = kinds.iter().filter(|&&k| k == CoreKind::Efficiency).count();
        // On non-Windows HT hybrid CPUs (where E-cores lack SMT), `p_log - e_extra = p_phys`.
        if p_log > 0 && e_log > 0 && physical_count < logical_count {
            let smt_threads = logical_count.saturating_sub(physical_count);
            let p_phys = p_log.saturating_sub(smt_threads).max(1);
            (kinds, p_phys, e_log)
        } else {
            (kinds, p_log, e_log)
        }
    }
}

/// Read `(cpu_sockets, l1_cache_bytes, l2_cache_bytes, l3_cache_bytes)`.
pub fn read_cpu_cache_and_sockets() -> (usize, u64, u64, u64) {
    #[cfg(windows)]
    {
        windows::system_info::read_cpu_cache_and_sockets()
    }
    #[cfg(target_os = "linux")]
    {
        read_linux_cpu_cache_and_sockets()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (1, 0, 0, 0)
    }
}

#[cfg(target_os = "linux")]
fn read_linux_cpu_cache_and_sockets() -> (usize, u64, u64, u64) {
    let mut sockets = std::collections::HashSet::new();
    let mut seen_caches = std::collections::HashSet::new();
    let (mut l1, mut l2, mut l3) = (0u64, 0u64, 0u64);
    if let Ok(rd) = std::fs::read_dir("/sys/devices/system/cpu") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.starts_with("cpu") || !name[3..].chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let base = ent.path();
            if let Ok(pkg) = std::fs::read_to_string(base.join("topology/physical_package_id")) {
                sockets.insert(pkg.trim().to_string());
            }
            if let Ok(crd) = std::fs::read_dir(base.join("cache")) {
                for ce in crd.flatten() {
                    let cp = ce.path();
                    let lvl: u8 = std::fs::read_to_string(cp.join("level"))
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    let ctype = std::fs::read_to_string(cp.join("type"))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let shared = std::fs::read_to_string(cp.join("shared_cpu_list"))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let sz_s = std::fs::read_to_string(cp.join("size"))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let sz = if let Some(k) = sz_s.strip_suffix('K') {
                        k.parse::<u64>().unwrap_or(0) * 1024
                    } else if let Some(m) = sz_s.strip_suffix('M') {
                        m.parse::<u64>().unwrap_or(0) * 1024 * 1024
                    } else {
                        sz_s.parse::<u64>().unwrap_or(0)
                    };
                    if lvl > 0 && sz > 0 && seen_caches.insert((lvl, ctype, shared)) {
                        match lvl {
                            1 => l1 = l1.saturating_add(sz),
                            2 => l2 = l2.saturating_add(sz),
                            3 => l3 = l3.saturating_add(sz),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    (sockets.len().max(1), l1, l2, l3)
}

/// Sample OS-level commit charge, kernel pools, handles/threads & kernel-mode CPU %.
pub fn sample_system_perf_counters() -> SystemPerfCounters {
    #[cfg(windows)]
    {
        windows::system_info::sample_system_perf_counters()
    }
    #[cfg(target_os = "linux")]
    {
        sample_linux_perf_counters()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        SystemPerfCounters::default()
    }
}

#[cfg(target_os = "linux")]
fn sample_linux_perf_counters() -> SystemPerfCounters {
    use std::sync::{LazyLock, Mutex};
    static PREV_STAT: LazyLock<Mutex<Option<(u64, u64)>>> = LazyLock::new(|| Mutex::new(None));
    let mut out = SystemPerfCounters::default();
    if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
        if let Some(line) = stat.lines().next() {
            let nums: Vec<u64> = line
                .split_whitespace()
                .skip(1)
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if nums.len() >= 4 {
                let sys_t = nums[2]
                    + nums.get(5).copied().unwrap_or(0)
                    + nums.get(6).copied().unwrap_or(0);
                let total: u64 = nums.iter().sum();
                if let Ok(mut g) = PREV_STAT.lock() {
                    if let Some((ps, pt)) = *g {
                        let dt = total.saturating_sub(pt);
                        if dt > 0 {
                            out.kernel_cpu_pct =
                                Some(((sys_t.saturating_sub(ps)) as f64 / dt as f64 * 100.0).clamp(0.0, 100.0) as f32);
                        }
                    }
                    *g = Some((sys_t, total));
                }
            }
        }
    }
    if let Ok(mi) = std::fs::read_to_string("/proc/meminfo") {
        let mut cached = 0u64;
        let mut modified = 0u64;
        let mut mem_free = 0u64;
        let mut slab = 0u64;
        for line in mi.lines() {
            let mut it = line.split_whitespace();
            let k = it.next().unwrap_or("");
            let v = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) * 1024;
            match k {
                "CommitLimit:" => out.commit_limit_bytes = v,
                "Committed_AS:" => out.commit_total_bytes = v,
                "Cached:" | "Buffers:" => cached = cached.saturating_add(v),
                "Dirty:" | "Writeback:" => modified = modified.saturating_add(v),
                "MemFree:" => mem_free = v,
                "Slab:" => slab = v,
                _ => {}
            }
        }
        out.system_cache_bytes = cached;
        out.standby_bytes = cached.saturating_sub(modified);
        out.modified_bytes = modified;
        out.free_bytes = mem_free;
        out.kernel_nonpaged_bytes = slab;
    }
    out
}

/// Sample hardware physical disk throughput, active time %, queue depth & IOPS.
pub fn sample_physical_disks() -> Vec<PhysicalDiskPerf> {
    #[cfg(windows)]
    {
        windows::system_info::sample_physical_disks()
    }
    #[cfg(target_os = "linux")]
    {
        sample_linux_physical_disks()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn sample_linux_physical_disks() -> Vec<PhysicalDiskPerf> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    use std::time::Instant;

    #[derive(Clone, Copy)]
    struct DiskSample {
        reads: u64,
        sectors_read: u64,
        writes: u64,
        sectors_written: u64,
        in_flight: u64,
        io_ms: u64,
    }

    static PREV: LazyLock<Mutex<Option<(Instant, HashMap<String, DiskSample>)>>> =
        LazyLock::new(|| Mutex::new(None));

    let is_whole_disk = |name: &str| -> bool {
        if let Some(rest) = name.strip_prefix("sd").or_else(|| name.strip_prefix("vd")).or_else(|| name.strip_prefix("xvd")) {
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase());
        }
        if let Some(rest) = name.strip_prefix("nvme") {
            return rest.contains('n') && !rest.contains('p');
        }
        if let Some(rest) = name.strip_prefix("mmcblk") {
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        }
        false
    };

    let Ok(raw) = std::fs::read_to_string("/proc/diskstats") else {
        return Vec::new();
    };
    let now = Instant::now();
    let mut cur: HashMap<String, DiskSample> = HashMap::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 14 {
            continue;
        }
        let dev = cols[2];
        if !is_whole_disk(dev) {
            continue;
        }
        let p = |idx: usize| cols[idx].parse::<u64>().unwrap_or(0);
        cur.insert(
            dev.to_string(),
            DiskSample {
                reads: p(3),
                sectors_read: p(5),
                writes: p(7),
                sectors_written: p(9),
                in_flight: p(11),
                io_ms: p(12),
            },
        );
    }

    let Ok(mut guard) = PREV.lock() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some((prev_t, prev_map)) = guard.as_ref() {
        let dt = now.saturating_duration_since(*prev_t).as_secs_f64().max(0.05);
        let mut names: Vec<&String> = cur.keys().collect();
        names.sort();
        for name in names {
            let s = cur[name];
            if let Some(prev) = prev_map.get(name) {
                let r_bps = s.sectors_read.saturating_sub(prev.sectors_read) as f64 * 512.0 / dt;
                let w_bps = s.sectors_written.saturating_sub(prev.sectors_written) as f64 * 512.0 / dt;
                let r_iops = (s.reads.saturating_sub(prev.reads) as f64 / dt) as f32;
                let w_iops = (s.writes.saturating_sub(prev.writes) as f64 / dt) as f32;
                let active_pct = ((s.io_ms.saturating_sub(prev.io_ms) as f64 / (dt * 1000.0)) * 100.0)
                    .clamp(0.0, 100.0) as f32;
                out.push(PhysicalDiskPerf {
                    instance: name.clone(),
                    read_bps: r_bps,
                    write_bps: w_bps,
                    active_pct,
                    queue_depth: s.in_flight as f32,
                    read_iops: r_iops,
                    write_iops: w_iops,
                });
            }
        }
    }
    *guard = Some((now, cur));
    out
}

/// Sample PIDs of applications with visible top-level windows currently reported as hung / Not Responding.
pub fn sample_hung_pids() -> std::collections::HashSet<u32> {
    #[cfg(windows)]
    {
        windows::system_info::sample_hung_pids()
    }
    #[cfg(not(windows))]
    {
        std::collections::HashSet::new()
    }
}

/// Sample which logical processor indices are currently parked by the OS scheduler.
pub fn sample_parked_cores(logical_count: usize) -> Vec<bool> {
    #[cfg(windows)]
    {
        windows::system_info::sample_parked_cores(logical_count)
    }
    #[cfg(not(windows))]
    {
        vec![false; logical_count]
    }
}

/// Sample per-process `(thread_count, handle_or_fd_count)` efficiently in a single OS pass.
pub fn sample_process_thread_handle_counts() -> std::collections::HashMap<u32, (u32, u32)> {
    #[cfg(windows)]
    {
        windows::system_info::sample_process_thread_handle_counts()
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = std::collections::HashMap::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let name = ent.file_name();
                let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let mut threads = 0u32;
                if let Ok(status) = std::fs::read_to_string(ent.path().join("status")) {
                    for line in status.lines() {
                        if let Some(rest) = line.strip_prefix("Threads:") {
                            threads = rest.trim().parse::<u32>().unwrap_or(0);
                            break;
                        }
                    }
                }
                let fds = std::fs::read_dir(ent.path().join("fd"))
                    .map(|it| it.count() as u32)
                    .unwrap_or(0);
                out.insert(pid, (threads, fds));
            }
        }
        out
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        std::collections::HashMap::new()
    }
}

/// Sample all GPUs (multi-GPU aware).
pub fn sample_gpus() -> Vec<GpuMetric> {
    #[cfg(windows)]
    {
        windows::system_info::sample_gpus()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::sample_gpus()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::sample_gpus()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Sample AC / Battery power status.
pub fn sample_power_status() -> PowerStatus {
    #[cfg(windows)]
    {
        windows::system_info::sample_power_status()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::sample_power_status()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::sample_power_status()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        PowerStatus {
            status_label: "Unavailable".to_string(),
            ..Default::default()
        }
    }
}

/// Read motherboard & BIOS strings if available.
pub fn read_board_bios() -> (String, String) {
    #[cfg(windows)]
    {
        windows::system_info::read_board_bios()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::read_board_bios()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::read_board_bios()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        ("Unavailable".to_string(), "Unavailable".to_string())
    }
}

/// Enumerate OS services.
pub fn list_services() -> Vec<ServiceEntry> {
    #[cfg(windows)]
    {
        windows::system_info::list_services()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::list_services()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::list_services()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Start / Stop / Restart an OS service.
pub fn control_service(name: &str, action: ServiceAction) -> Result<String, String> {
    #[cfg(windows)]
    {
        windows::system_info::control_service(name, action)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::control_service(name, action)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::control_service(name, action)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (name, action);
        Err("Unsupported OS".to_string())
    }
}

/// Enumerate startup applications.
pub fn list_startup_apps() -> Vec<StartupEntry> {
    #[cfg(windows)]
    {
        windows::system_info::list_startup_apps()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::list_startup_apps()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::list_startup_apps()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Enable / disable a startup entry non-destructively.
pub fn toggle_startup_app(entry: &StartupEntry, enable: bool) -> Result<String, String> {
    #[cfg(windows)]
    {
        windows::system_info::toggle_startup_app(entry, enable)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::toggle_startup_app(entry, enable)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::toggle_startup_app(entry, enable)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (entry, enable);
        Err("Unsupported OS".to_string())
    }
}

/// Enumerate installed applications / packages.
pub fn list_installed_apps() -> Vec<InstalledApp> {
    #[cfg(windows)]
    {
        windows::system_info::list_installed_apps()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::list_installed_apps()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::list_installed_apps()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Enumerate active user sessions.
pub fn list_user_sessions() -> Vec<UserSession> {
    #[cfg(windows)]
    {
        windows::system_info::list_user_sessions()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::list_user_sessions()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::list_user_sessions()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Enumerate physical drives & SMART / NVMe health telemetry.
pub fn list_drive_smart() -> Vec<DriveSmartInfo> {
    #[cfg(windows)]
    {
        windows::system_info::list_drive_smart()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::list_drive_smart()
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::list_drive_smart()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Query `(process_affinity_mask, system_affinity_mask)` for `pid` (up to 64 logical CPUs in group 0).
pub fn get_process_affinity(pid: u32) -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        windows::system_info::get_process_affinity(pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::get_process_affinity(pid)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Set CPU affinity bitmask for `pid` (must have at least one valid bit set).
pub fn set_process_affinity(pid: u32, mask: u64) -> Result<(), String> {
    if mask == 0 {
        return Err("Affinity mask must include at least one CPU core".to_string());
    }
    #[cfg(windows)]
    {
        windows::system_info::set_process_affinity(pid, mask)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::set_process_affinity(pid, mask)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (pid, mask);
        Err("CPU affinity editing is supported on Windows and Linux".to_string())
    }
}

/// Split a raw command line (`"C:\Program Files\App\app.exe" --flag` or `app.exe --flag`)
/// into `(executable, remaining_args)`.
///
/// Handles unquoted paths with spaces on Windows when a `.exe` / `.lnk` / `.bat` / `.cmd` / `.com`
/// file exists at the prefix before the space.
pub fn split_command_and_args(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
        return (rest.to_string(), String::new());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
        return (rest.to_string(), String::new());
    }
    if std::path::Path::new(trimmed).exists() {
        return (trimmed.to_string(), String::new());
    }
    // Check for unquoted paths containing spaces (common in legacy Windows Run keys).
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_whitespace() {
            let prefix = &trimmed[..idx];
            let lower = prefix.to_ascii_lowercase();
            if lower.ends_with(".exe")
                || lower.ends_with(".lnk")
                || lower.ends_with(".bat")
                || lower.ends_with(".cmd")
                || lower.ends_with(".com")
            {
                return (prefix.to_string(), trimmed[idx..].trim().to_string());
            }
        }
    }
    if let Some(sp) = trimmed.find(char::is_whitespace) {
        (trimmed[..sp].to_string(), trimmed[sp..].trim().to_string())
    } else {
        (trimmed.to_string(), String::new())
    }
}

/// Launch an executable/shortcut with optional arguments, working directory, and elevation,
/// returning the spawned PID when available so CPU affinity can be applied immediately.
pub fn launch_process_with_options(
    command: &str,
    extra_args: &str,
    working_dir: &str,
    elevated: bool,
) -> Result<Option<u32>, String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err("Please specify an executable or command".to_string());
    }
    #[cfg(windows)]
    {
        windows::system_info::launch_process_with_options(trimmed, extra_args, working_dir, elevated)
    }
    #[cfg(not(windows))]
    {
        let _ = elevated;
        let (exe, inline_args) = split_command_and_args(trimmed);
        let combined_args = match (inline_args.is_empty(), extra_args.trim().is_empty()) {
            (true, true) => String::new(),
            (false, true) => inline_args,
            (true, false) => extra_args.trim().to_string(),
            (false, false) => format!("{inline_args} {}", extra_args.trim()),
        };
        let has_shell_meta = combined_args
            .chars()
            .any(|c| matches!(c, '|' | '&' | ';' | '<' | '>' | '$' | '`'));
        let mut cmd = if !has_shell_meta && !exe.is_empty() {
            let mut c = std::process::Command::new(&exe);
            for tok in parse_simple_unix_args(&combined_args) {
                c.arg(tok);
            }
            c
        } else {
            let full = if combined_args.is_empty() {
                trimmed.to_string()
            } else {
                format!("{trimmed} {combined_args}")
            };
            let mut c = std::process::Command::new("sh");
            c.args(["-c", &full]);
            c
        };
        let cwd = working_dir.trim();
        if !cwd.is_empty() && std::path::Path::new(cwd).is_dir() {
            cmd.current_dir(cwd);
        }
        cmd.spawn()
            .map(|child| Some(child.id()))
            .map_err(|e| format!("Failed to start '{trimmed}': {e}"))
    }
}

#[cfg(not(windows))]
fn parse_simple_unix_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Toggle Efficiency Mode / EcoQoS for `pid` (Windows 11 `ProcessPowerThrottling`).
pub fn set_process_efficiency_mode(pid: u32, enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::system_info::set_process_efficiency_mode(pid, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, enabled);
        Err("Efficiency Mode (EcoQoS) is Windows-only".to_string())
    }
}

/// Launch a new command / executable (classic Task Manager "Run new task" dialog).
pub fn launch_new_task(command_line: &str, elevated: bool) -> Result<(), String> {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return Err("Please enter a program, folder, or command to run".to_string());
    }
    #[cfg(windows)]
    {
        windows::system_info::launch_new_task(trimmed, elevated)
    }
    #[cfg(not(windows))]
    {
        let _ = elevated;
        std::process::Command::new("sh")
            .args(["-c", trimmed])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to start '{trimmed}': {e}"))
    }
}

/// Terminate or force-kill a process.
pub fn terminate_process(pid: u32, force: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::system_info::terminate_process(pid, force)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::terminate_process(pid, force)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::terminate_process(pid, force)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, force);
        Err("Unsupported OS".to_string())
    }
}

/// Suspend or resume a running process.
pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::system_info::set_process_suspended(pid, suspend)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::set_process_suspended(pid, suspend)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::set_process_suspended(pid, suspend)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, suspend);
        Err("Unsupported OS".to_string())
    }
}

/// Change a process scheduling priority.
pub fn set_process_priority(pid: u32, priority: ProcessPriority) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::system_info::set_process_priority(pid, priority)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::set_process_priority(pid, priority)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::set_process_priority(pid, priority)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, priority);
        Err("Unsupported OS".to_string())
    }
}

/// Read current process priority label if accessible.
pub fn get_process_priority(pid: u32) -> Option<ProcessPriority> {
    #[cfg(windows)]
    {
        windows::system_info::get_process_priority(pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_info::get_process_priority(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::system_info::get_process_priority(pid)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// Open the containing folder in the native file manager.
pub fn open_file_location(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("Empty executable path".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let windir = std::env::var_os("WINDIR").unwrap_or_else(|| "C:\\Windows".into());
        let explorer = std::path::PathBuf::from(windir).join("explorer.exe");
        let safe = path.replace('"', "");
        std::process::Command::new(if explorer.is_file() {
            explorer
        } else {
            std::path::PathBuf::from("explorer.exe")
        })
        .raw_arg(format!("/select,\"{safe}\""))
        .spawn()
        .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let dir = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(path));
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .args(["-R", path])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err("Unsupported OS".to_string())
    }
}

/// Resolve an executable inside `%SystemRoot%\System32` on Windows so elevated launches
/// never fall back to CWD or writable `PATH` entries.
#[cfg(windows)]
pub fn windows_system32_exe(exe_name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .unwrap_or_else(|| "C:\\Windows".into());
    let cand = std::path::PathBuf::from(root).join("System32").join(exe_name);
    if cand.is_file() {
        cand
    } else {
        std::path::PathBuf::from(exe_name)
    }
}

/// Native file picker for opening an arbitrary file with a custom Windows filter string
/// (pairs separated by `\0`, terminated by `\0\0`). Always sets `OFN_NOCHANGEDIR`.
pub fn pick_open_file(title_str: &str, win_filter_nul: &str) -> Option<String> {
    #[cfg(windows)]
    {
        use ::windows::core::{PCWSTR, PWSTR};
        use ::windows::Win32::UI::Controls::Dialogs::{
            GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
            OPENFILENAMEW,
        };
        let mut buf = [0u16; 1024];
        let filter: Vec<u16> = win_filter_nul.encode_utf16().collect();
        let title: Vec<u16> = format!("{title_str}\0").encode_utf16().collect();
        let mut ofn = OPENFILENAMEW::default();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.lpstrFilter = PCWSTR(filter.as_ptr());
        ofn.lpstrFile = PWSTR(buf.as_mut_ptr());
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = PCWSTR(title.as_ptr());
        ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if unsafe { GetOpenFileNameW(&mut ofn).as_bool() } {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            (len > 0).then(|| String::from_utf16_lossy(&buf[..len]))
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = win_filter_nul;
        let out = std::process::Command::new("zenity")
            .args(["--file-selection", &format!("--title={title_str}")])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = win_filter_nul;
        let safe_title = title_str.replace('"', "");
        let script = format!("POSIX path of (choose file with prompt \"{safe_title}\")");
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (title_str, win_filter_nul);
        None
    }
}

/// Native file picker for selecting an executable path (returns `None` on cancel).
pub fn pick_executable_file() -> Option<String> {
    pick_open_file(
        "Select executable",
        "Executables (*.exe)\0*.exe\0All files (*.*)\0*.*\0\0",
    )
}

/// Open a local directory in the OS file manager (Explorer / Finder / xdg-open).
pub fn open_folder_in_file_manager(path: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("Failed to create folder: {e}"))?;
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch Explorer: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch Finder: {e}"))
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch file manager: {e}"))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err("Opening folders is unsupported on this OS".to_string())
    }
}

/// Heuristic port-based encryption inference when payload is unavailable.
pub fn infer_encryption_from_port(remote_port: u16, local_port: u16, proto: ProtocolType) -> EncryptionType {
    let p = remote_port.min(local_port);
    match (proto, p) {
        (ProtocolType::Tcp, 443 | 8443 | 993 | 995 | 465 | 853 | 636 | 990) => EncryptionType::Tls,
        (ProtocolType::Tcp, 22) => EncryptionType::Ssh,
        (ProtocolType::Udp, 443) => EncryptionType::Tls13, // QUIC / HTTP3
        (ProtocolType::Udp, 51820) => EncryptionType::Wireguard,
        (ProtocolType::Udp | ProtocolType::Tcp, 1194) => EncryptionType::Openvpn,
        (ProtocolType::Udp, 500 | 4500) => EncryptionType::Ipsec,
        (ProtocolType::Tcp, 80 | 8080 | 21 | 23 | 25 | 110 | 143) => EncryptionType::None,
        (ProtocolType::Udp, 53 | 67 | 68 | 123 | 1900 | 5353) => EncryptionType::None,
        _ => EncryptionType::Unknown,
    }
}

/// Well-known TCP/UDP port-to-service name lookup (offline, zero dependencies).
pub fn port_service_name(port: u16, proto: ProtocolType) -> Option<&'static str> {
    match (proto, port) {
        (ProtocolType::Udp, 443) => Some("QUIC"),
        (ProtocolType::Tcp, 443) => Some("HTTPS"),
        (_, 80) => Some("HTTP"),
        (_, 53) => Some("DNS"),
        (_, 853) => Some("DoT"),
        (_, 22) => Some("SSH"),
        (_, 20) => Some("FTP-Data"),
        (_, 21) => Some("FTP"),
        (_, 23) => Some("Telnet"),
        (_, 25) => Some("SMTP"),
        (_, 67 | 68) => Some("DHCP"),
        (_, 69) => Some("TFTP"),
        (_, 110) => Some("POP3"),
        (_, 123) => Some("NTP"),
        (_, 135) => Some("RPC"),
        (_, 137..=139) => Some("NetBIOS"),
        (_, 143) => Some("IMAP"),
        (_, 161 | 162) => Some("SNMP"),
        (_, 389) => Some("LDAP"),
        (_, 445) => Some("SMB"),
        (_, 465) => Some("SMTPS"),
        (_, 500) => Some("IKE"),
        (_, 514) => Some("Syslog"),
        (_, 587) => Some("SMTP-Sub"),
        (_, 636) => Some("LDAPS"),
        (_, 990) => Some("FTPS"),
        (_, 993) => Some("IMAPS"),
        (_, 995) => Some("POP3S"),
        (_, 1194) => Some("OpenVPN"),
        (_, 1433) => Some("MSSQL"),
        (_, 1521) => Some("Oracle"),
        (_, 1883) => Some("MQTT"),
        (_, 1900) => Some("SSDP"),
        (_, 2049) => Some("NFS"),
        (_, 3306) => Some("MySQL"),
        (_, 3389) => Some("RDP"),
        (_, 3478 | 3479) => Some("STUN"),
        (_, 4500) => Some("IPsec-NAT"),
        (_, 5060 | 5061) => Some("SIP"),
        (_, 5222 | 5228) => Some("XMPP"),
        (_, 5353) => Some("mDNS"),
        (_, 5355) => Some("LLMNR"),
        (_, 5432) => Some("Postgres"),
        (_, 5672) => Some("AMQP"),
        (_, 5900) => Some("VNC"),
        (_, 6379) => Some("Redis"),
        (_, 6443) => Some("K8s-API"),
        (_, 6881..=6889) => Some("BitTorrent"),
        (_, 8000 | 8080 | 8081) => Some("HTTP-Alt"),
        (_, 8443) => Some("HTTPS-Alt"),
        (_, 8883) => Some("MQTTS"),
        (_, 9000) => Some("App/HTTP"),
        (_, 9090) => Some("Prometheus"),
        (_, 9200) => Some("Elastic"),
        (_, 11211) => Some("Memcached"),
        (_, 25565) => Some("Minecraft"),
        (_, 27017) => Some("MongoDB"),
        (_, 27015..=27036) => Some("Steam/Game"),
        (ProtocolType::Udp, 51820) => Some("WireGuard"),
        _ => None,
    }
}

/// Format a port with optional known service tag (`"443 · HTTPS"` or `"54122"`).
pub fn format_port_service(port: u16, proto: ProtocolType) -> String {
    match port_service_name(port, proto) {
        Some(svc) => format!("{port} · {svc}"),
        None => port.to_string(),
    }
}

/// Refine `RawConnection::direction` across a snapshot using active `LISTEN` sockets
/// (handles user-space listening ports ≥ 1024 such as 3000, 3389 RDP, 8080, and game servers).
pub fn resolve_listener_directions(conns: &mut [RawConnection]) {
    use std::collections::HashSet;
    let mut pid_listeners: HashSet<(u32, u16, ProtocolType)> = HashSet::new();
    let mut exact_listeners: HashSet<(String, u16, ProtocolType)> = HashSet::new();
    let mut any_listeners: HashSet<(u16, ProtocolType)> = HashSet::new();

    for c in conns.iter() {
        if c.state == SocketState::Listen && c.local_port > 0 {
            pid_listeners.insert((c.pid, c.local_port, c.protocol));
            let ip_clean = c.local_ip.trim();
            if ip_clean == "0.0.0.0" || ip_clean == "::" || ip_clean == "[::]" {
                any_listeners.insert((c.local_port, c.protocol));
            } else {
                exact_listeners.insert((ip_clean.to_string(), c.local_port, c.protocol));
            }
        }
    }

    for c in conns.iter_mut() {
        if c.state.is_listening() || c.remote_port == 0 {
            c.direction = Direction::Inbound;
            continue;
        }
        let is_inbound_listener = pid_listeners.contains(&(c.pid, c.local_port, c.protocol))
            || exact_listeners.contains(&(c.local_ip.clone(), c.local_port, c.protocol))
            || any_listeners.contains(&(c.local_port, c.protocol));
        if is_inbound_listener {
            // For loopback self-connections (client port high, server port listening),
            // only mark the side whose local_port matches the listener.
            c.direction = Direction::Inbound;
        } else {
            c.direction = infer_direction(c.local_port, c.remote_port);
        }
    }
}

/// Infer connection direction heuristically from local vs remote port (fallback when no listener matches).
pub fn infer_direction(local_port: u16, remote_port: u16) -> Direction {
    if remote_port == 0 {
        return Direction::Inbound;
    }
    if local_port >= 49152 && remote_port < 49152 {
        Direction::Outbound
    } else if local_port < 1024 && remote_port >= 1024 {
        Direction::Inbound
    } else if remote_port < 1024 && local_port >= 1024 {
        Direction::Outbound
    } else if local_port < 49152
        && remote_port >= 49152
        && port_service_name(local_port, ProtocolType::Tcp).is_some()
    {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
struct UnsupportedFirewall;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
impl FirewallDriver for UnsupportedFirewall {
    fn initialize(&mut self) -> Result<String, String> {
        Ok("Firewall backend unsupported on this OS".to_string())
    }
    fn summary(&self) -> FirewallBackendSummary {
        FirewallBackendSummary {
            backend_name: "Unsupported".to_string(),
            status_detail: "Unsupported OS".to_string(),
            ..Default::default()
        }
    }
    fn apply_rule(&mut self, _: &AccessRule, _: &[IpAddr]) -> Result<InstalledRuleHandle, String> {
        Err("Unsupported OS".to_string())
    }
    fn remove_rule(&mut self, _: u32, _: &InstalledRuleHandle) -> Result<(), String> {
        Ok(())
    }
    fn purge_all_rustytrace_filters(&mut self) -> Result<usize, String> {
        Ok(0)
    }
    fn count_installed_filters(&self) -> Result<usize, String> {
        Ok(0)
    }
    fn kill_matching_connections(&self, _: &AccessRule) -> usize {
        0
    }
    fn kill_single_tcp(&self, _: &str, _: u16, _: &str, _: u16) -> Result<(), String> {
        Err("Unsupported OS".to_string())
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
struct UnsupportedNetMonitor;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
impl NetMonitorDriver for UnsupportedNetMonitor {
    fn mode_label(&self) -> String {
        "Unsupported".to_string()
    }
    fn poll_connections(&mut self) -> Vec<RawConnection> {
        Vec::new()
    }
}
