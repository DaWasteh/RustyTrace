/// Central Background Telemetry Hub
///
/// Collects all system (TMOG) + network + firewall telemetry on a dedicated background
/// thread and publishes immutable `Arc<TelemetrySnapshot>` values so the 60Hz egui UI
/// never stalls on OS APIs, DNS lookups, or WFP/nftables mutations.
pub mod benchmark;
pub mod disk_analyzer;
pub mod flight_recorder;
pub mod history;

use crate::config::AppConfig;
use crate::core::affinity_rules::{AffinityPreset, AffinityRuleStore, SavedAffinityRule};
use crate::core::app_history::{AppHistoryEntry, AppHistoryTracker};
use crate::core::firewall::{
    FirewallBackendSummary, FirewallEvent, FirewallManager, RuleEnforcementState,
};
use crate::core::rule_engine::{AccessRule, FlowQuery, RuleEngine};
use crate::core::startup_queue::StartupQueueRunner;
use crate::dns_cache::{self, DnsCacheEntry};
use crate::platform::{
    self, CoreKind, DriveSmartInfo, GpuMetric, HardwareInfo, InstalledApp, LiveConnection,
    PhysicalDiskPerf, PowerStatus, ProcessPriority, ServiceAction, ServiceEntry, StartupEntry,
    SystemPerfCounters, ThermalSensor, UserSession,
};
use crate::tricorder::telemetry::CpuTopology;
use crate::types::{current_timestamp_ms, ProtocolType, RuleAction};
use flight_recorder::{
    default_archive_dir, FlightArchiveManager, FlightArchiveStatus, FlightDestinationEntry,
    FlightFrame, FlightGpuEntry, FlightProcessEntry, FlightRecorder,
};
use history::{LogSeriesSnapshot, LogTimeSeries, RingSeries};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use sysinfo::{
    Components, CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind,
    ProcessesToUpdate, System, UpdateKind, Users,
};

const HISTORY_LEN: usize = 120;

/// Persistent process identity surviving OS PID reuse (TMOG signature!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time: u64,
}

/// Full TMOG + Network enriched process row.
#[derive(Debug, Clone)]
pub struct RichProcess {
    pub identity: ProcessIdentity,
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub user: String,
    pub status: String,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
    pub virtual_memory_bytes: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub disk_read_total: u64,
    pub disk_write_total: u64,
    pub net_tx_bps: f64,
    pub net_rx_bps: f64,
    pub net_sent_total: u64,
    pub net_recv_total: u64,
    pub active_connections: usize,
    pub unique_remote_ips: usize,
    pub run_time_secs: u64,
    pub thread_count: u32,
    pub handle_count: u32,
    pub is_hung: bool,
    pub priority: Option<ProcessPriority>,
    pub has_block_rule: bool,
    pub has_allow_rule: bool,
    pub is_self: bool,
    pub cpu_history: Vec<f32>,
    pub net_history: Vec<f32>,
    pub cpu_log: LogSeriesSnapshot,
    pub net_log: LogSeriesSnapshot,
}

/// Per-application aggregated network traffic summary (Dashboard Top Talkers & Graph).
#[derive(Debug, Clone)]
pub struct AppNetSummary {
    pub app_key: String,
    pub name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub active_connections: usize,
    pub unique_ips: Vec<String>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub tx_rate_bps: f64,
    pub rx_rate_bps: f64,
    pub has_block_rule: bool,
    pub has_byte_telemetry: bool,
}

/// Per-remote-IP aggregated destination summary (Dashboard Top Destinations & Graph).
#[derive(Debug, Clone)]
pub struct RemoteDestSummary {
    pub remote_ip: String,
    pub domain: Option<String>,
    pub display_label: String,
    pub provider: String,
    pub is_local: bool,
    pub apps: Vec<String>,
    pub top_app_path: String,
    pub ports: Vec<u16>,
    pub active_connections: usize,
    pub seen_count: u32,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub tx_rate_bps: f64,
    pub rx_rate_bps: f64,
    pub avg_rtt_ms: Option<f32>,
    pub is_blocked_any: bool,
}

/// Network interface (NIC) telemetry row.
#[derive(Debug, Clone)]
pub struct NicMetric {
    pub name: String,
    pub mac: String,
    pub ips: Vec<String>,
    pub rx_rate_bps: f64,
    pub tx_rate_bps: f64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub errors_rx: u64,
    pub errors_tx: u64,
    pub rx_history: Vec<f32>,
    pub tx_history: Vec<f32>,
    pub rx_log: LogSeriesSnapshot,
    pub tx_log: LogSeriesSnapshot,
}

/// Logical mounted disk/volume telemetry row.
#[derive(Debug, Clone)]
pub struct DiskMetric {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub is_removable: bool,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
}

/// Per-GPU logarithmic peak-preserving engine & VRAM history series (TMOG 4-quadrant GPU view!).
#[derive(Debug, Clone, Default)]
pub struct GpuEngineLogs {
    pub eng_3d: LogSeriesSnapshot,
    pub eng_copy: LogSeriesSnapshot,
    pub eng_video: LogSeriesSnapshot,
    pub eng_compute: LogSeriesSnapshot,
    pub vram_pct: LogSeriesSnapshot,
    pub shared_vram_pct: LogSeriesSnapshot,
}

/// Per-physical-disk logarithmic peak-preserving I/O history series.
#[derive(Debug, Clone, Default)]
pub struct DiskIoLogs {
    pub read_bps: LogSeriesSnapshot,
    pub write_bps: LogSeriesSnapshot,
    pub active_pct: LogSeriesSnapshot,
}

/// Per-rule session hit counters shown in the Firewall Rules view.
#[derive(Debug, Clone, Default)]
pub struct RuleHitStats {
    pub active_matches: usize,
    pub total_hits: u64,
    pub last_hit_ms: Option<u64>,
}

/// RustyTrace's own resource footprint (TMOG self-monitoring badge!).
#[derive(Debug, Clone, Default)]
pub struct SelfUsage {
    pub pid: u32,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
}

/// Immutable snapshot read by the 60Hz egui UI thread with zero lock contention.
#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub tick: u64,
    pub timestamp_ms: u64,
    pub refresh_interval_ms: u64,
    pub uptime_secs: u64,
    pub elevated: bool,
    pub net_mode_label: String,
    pub etw_events: u64,

    // Hardware & static properties
    pub hardware: HardwareInfo,
    pub cpu_topology: CpuTopology,
    pub core_kinds: Vec<CoreKind>,
    pub parked_cores: Vec<bool>,

    // CPU
    pub cpu_global_pct: f32,
    pub cpu_kernel_pct: Option<f32>,
    pub cpu_freq_mhz: u64,
    pub per_core_pct: Vec<f32>,
    pub per_core_freq_mhz: Vec<u64>,
    pub cpu_history: Vec<f32>,
    pub cpu_log: LogSeriesSnapshot,
    pub cpu_kernel_log: LogSeriesSnapshot,
    pub per_core_history: Vec<Vec<f32>>,
    pub per_core_log: Vec<LogSeriesSnapshot>,
    pub sys_perf: SystemPerfCounters,

    // Memory
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub ram_available_bytes: u64,
    pub ram_pct: f32,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub ram_history: Vec<f32>,
    pub ram_log: LogSeriesSnapshot,

    // GPUs (multi-GPU + 4-engine & VRAM histories!)
    pub gpus: Vec<GpuMetric>,
    pub gpu_util_history: Vec<Vec<f32>>,
    pub gpu_util_log: Vec<LogSeriesSnapshot>,
    pub gpu_engine_logs: Vec<GpuEngineLogs>,

    // Networks (adapters)
    pub nics: Vec<NicMetric>,
    pub net_total_rx_bps: f64,
    pub net_total_tx_bps: f64,
    pub net_session_rx_bytes: u64,
    pub net_session_tx_bytes: u64,
    pub net_rx_history: Vec<f32>,
    pub net_tx_history: Vec<f32>,
    pub net_rx_log: LogSeriesSnapshot,
    pub net_tx_log: LogSeriesSnapshot,
    pub top_app_timelines: Vec<(String, Vec<f32>)>,
    pub top_app_log: Vec<(String, LogSeriesSnapshot)>,

    // Disks (hardware PDH \PhysicalDisk when available, fallback to process I/O)
    pub disks: Vec<DiskMetric>,
    pub physical_disks: Vec<PhysicalDiskPerf>,
    pub disk_io_logs: HashMap<String, DiskIoLogs>,
    pub disk_io_is_hardware: bool,
    pub disk_total_read_bps: f64,
    pub disk_total_write_bps: f64,
    pub disk_read_history: Vec<f32>,
    pub disk_write_history: Vec<f32>,
    pub disk_read_log: LogSeriesSnapshot,
    pub disk_write_log: LogSeriesSnapshot,

    // Power & Thermals
    pub power: PowerStatus,
    pub thermals: Vec<ThermalSensor>,

    // Processes
    pub processes: Vec<RichProcess>,
    pub affinity_rules: Vec<SavedAffinityRule>,
    pub self_usage: SelfUsage,

    // Connections / Network Control
    pub connections: Vec<LiveConnection>,
    pub app_summaries: Vec<AppNetSummary>,
    pub dest_summaries: Vec<RemoteDestSummary>,
    pub active_tcp_count: usize,
    pub active_udp_count: usize,
    pub listening_count: usize,
    pub established_count: usize,
    pub inbound_count: usize,
    pub outbound_count: usize,
    pub total_connections_seen: u64,

    // Firewall & Rules
    pub rules: Vec<AccessRule>,
    pub rule_states: HashMap<u32, RuleEnforcementState>,
    pub rule_hits: HashMap<u32, RuleHitStats>,
    pub firewall_summary: FirewallBackendSummary,
    pub firewall_events: Vec<FirewallEvent>,
    pub sockets_killed: u64,

    // DNS Cache snapshot & offline observation log
    pub dns_entries: Vec<DnsCacheEntry>,
    pub dns_observations: Vec<dns_cache::DnsObservation>,

    // TMOG Extended Views
    pub app_history_since_ms: u64,
    pub app_history: Vec<AppHistoryEntry>,
    pub flight_frames: Vec<FlightFrame>,
    pub flight_recording: bool,
    pub flight_capacity: usize,
    pub flight_gpu_spike_threshold: f32,
    pub flight_archive: FlightArchiveStatus,

    // On-demand slow system lists (cached in background)
    pub services: Vec<ServiceEntry>,
    pub services_loaded: bool,
    pub startup_apps: Vec<StartupEntry>,
    pub startup_loaded: bool,
    pub installed_apps: Vec<InstalledApp>,
    pub installed_loaded: bool,
    pub user_sessions: Vec<UserSession>,
    pub drive_smart: Vec<DriveSmartInfo>,
    pub smart_loading: bool,

    // Feedback toast from last background command
    pub last_feedback: Option<(u64, bool, String)>,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            tick: 0,
            timestamp_ms: current_timestamp_ms(),
            refresh_interval_ms: 1000,
            uptime_secs: 0,
            elevated: crate::winmanifest::is_elevated(),
            net_mode_label: "Initializing...".to_string(),
            etw_events: 0,
            hardware: HardwareInfo::default(),
            cpu_topology: CpuTopology::default(),
            core_kinds: Vec::new(),
            parked_cores: Vec::new(),
            cpu_global_pct: 0.0,
            cpu_kernel_pct: None,
            cpu_freq_mhz: 0,
            per_core_pct: Vec::new(),
            per_core_freq_mhz: Vec::new(),
            cpu_history: Vec::new(),
            cpu_log: LogSeriesSnapshot::default(),
            cpu_kernel_log: LogSeriesSnapshot::default(),
            per_core_history: Vec::new(),
            per_core_log: Vec::new(),
            sys_perf: SystemPerfCounters::default(),
            ram_used_bytes: 0,
            ram_total_bytes: 0,
            ram_available_bytes: 0,
            ram_pct: 0.0,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            ram_history: Vec::new(),
            ram_log: LogSeriesSnapshot::default(),
            gpus: Vec::new(),
            gpu_util_history: Vec::new(),
            gpu_util_log: Vec::new(),
            gpu_engine_logs: Vec::new(),
            nics: Vec::new(),
            net_total_rx_bps: 0.0,
            net_total_tx_bps: 0.0,
            net_session_rx_bytes: 0,
            net_session_tx_bytes: 0,
            net_rx_history: Vec::new(),
            net_tx_history: Vec::new(),
            net_rx_log: LogSeriesSnapshot::default(),
            net_tx_log: LogSeriesSnapshot::default(),
            top_app_timelines: Vec::new(),
            top_app_log: Vec::new(),
            disks: Vec::new(),
            physical_disks: Vec::new(),
            disk_io_logs: HashMap::new(),
            disk_io_is_hardware: false,
            disk_total_read_bps: 0.0,
            disk_total_write_bps: 0.0,
            disk_read_history: Vec::new(),
            disk_write_history: Vec::new(),
            disk_read_log: LogSeriesSnapshot::default(),
            disk_write_log: LogSeriesSnapshot::default(),
            power: PowerStatus::default(),
            thermals: Vec::new(),
            processes: Vec::new(),
            affinity_rules: Vec::new(),
            self_usage: SelfUsage::default(),
            connections: Vec::new(),
            app_summaries: Vec::new(),
            dest_summaries: Vec::new(),
            active_tcp_count: 0,
            active_udp_count: 0,
            listening_count: 0,
            established_count: 0,
            inbound_count: 0,
            outbound_count: 0,
            total_connections_seen: 0,
            rules: Vec::new(),
            rule_states: HashMap::new(),
            rule_hits: HashMap::new(),
            firewall_summary: FirewallBackendSummary::default(),
            firewall_events: Vec::new(),
            sockets_killed: 0,
            dns_entries: Vec::new(),
            dns_observations: Vec::new(),
            app_history_since_ms: current_timestamp_ms(),
            app_history: Vec::new(),
            flight_frames: Vec::new(),
            flight_recording: true,
            flight_capacity: 900,
            flight_gpu_spike_threshold: 90.0,
            flight_archive: FlightArchiveStatus::default(),
            services: Vec::new(),
            services_loaded: false,
            startup_apps: Vec::new(),
            startup_loaded: false,
            installed_apps: Vec::new(),
            installed_loaded: false,
            user_sessions: Vec::new(),
            drive_smart: Vec::new(),
            smart_loading: false,
            last_feedback: None,
        }
    }
}

/// Commands dispatched from UI to background `TelemetryHub`.
pub enum HubCommand {
    UpsertRule {
        rule: AccessRule,
        kill_existing: bool,
    },
    DeleteRule(u32),
    ToggleRule {
        rule_id: u32,
        kill_existing: bool,
    },
    ExtendRule {
        rule_id: u32,
        extra_seconds: u64,
    },
    MakeRulePermanent(u32),
    SwapRulePriority {
        id_a: u32,
        id_b: u32,
    },
    ImportRules {
        rules: Vec<AccessRule>,
        replace: bool,
        kill_existing: bool,
    },
    ResyncRules {
        kill_existing: bool,
    },
    PurgeAllRules,
    KillTcpConnection {
        local_ip: String,
        local_port: u16,
        remote_ip: String,
        remote_port: u16,
    },
    ClearClosedConnections,
    RefreshServices,
    ControlService {
        name: String,
        action: ServiceAction,
    },
    RefreshStartup,
    ToggleStartup {
        entry: StartupEntry,
        enable: bool,
    },
    RefreshInstalledApps,
    RefreshSmart,
    RefreshUsers,
    ResetAppHistory,
    SetFlightRecording(bool),
    ClearFlightRecorder,
    ImportFlightFrames(Vec<FlightFrame>),
    DropFlightMarker(String),
    SetFlightArchiveEnabled {
        enabled: bool,
        max_days: u32,
        max_mb: u32,
    },
    SaveFlightArchiveNow,
    DeleteFlightArchiveSession(String),
    UpdateConfig {
        refresh_ms: u64,
        reverse_dns: bool,
        flight_seconds: usize,
        cpu_spike_threshold: f32,
        gpu_spike_threshold: f32,
        flight_archive_enabled: bool,
        flight_archive_max_days: u32,
        flight_archive_max_mb: u32,
    },
    ProcessTerminate {
        pid: u32,
        force: bool,
    },
    ProcessTerminateTree {
        pid: u32,
    },
    ProcessSuspend {
        pid: u32,
        suspend: bool,
    },
    ProcessSetPriority {
        pid: u32,
        priority: ProcessPriority,
    },
    ProcessSetAffinity {
        pid: u32,
        mask: u64,
    },
    SaveAffinityRule {
        display_name: String,
        preset: AffinityPreset,
    },
    DeleteAffinityRule {
        process_name: String,
    },
    ProcessSetEfficiency {
        pid: u32,
        enabled: bool,
    },
    ClearDnsCache,
}

/// Handle held by the UI to read snapshots and send non-blocking commands.
pub struct TelemetryHub {
    snapshot: Arc<RwLock<Arc<TelemetrySnapshot>>>,
    tx: Sender<HubCommand>,
    stop: Arc<AtomicBool>,
    next_rule_id_seq: std::sync::atomic::AtomicU32,
    worker: Option<std::thread::JoinHandle<()>>,
    pub disk_analyzer: DiskAnalyzerHandle,
    pub benchmarks: benchmark::BenchmarkRunner,
    pub traceroute: crate::traceroute::TracerouteRunner,
    pub startup_queue: StartupQueueRunner,
}

pub type DiskAnalyzerHandle = disk_analyzer::DiskAnalyzer;

impl TelemetryHub {
    pub fn start(config: &AppConfig) -> Self {
        let snapshot = Arc::new(RwLock::new(Arc::new(TelemetrySnapshot::default())));
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));

        let snap_bg = Arc::clone(&snapshot);
        let stop_bg = Arc::clone(&stop);
        let cfg_clone = config.clone();

        let worker = std::thread::Builder::new()
            .name("rt-telemetry-hub".to_string())
            .spawn(move || {
                run_hub_loop(cfg_clone, snap_bg, rx, stop_bg);
            })
            .ok();

        let initial_next_id = crate::core::rule_engine::get_rule_set().next_id().max(1);
        Self {
            snapshot,
            tx,
            stop,
            next_rule_id_seq: std::sync::atomic::AtomicU32::new(initial_next_id),
            worker,
            disk_analyzer: disk_analyzer::DiskAnalyzer::new(),
            benchmarks: benchmark::BenchmarkRunner::new(),
            traceroute: crate::traceroute::TracerouteRunner::new(),
            startup_queue: StartupQueueRunner::new(),
        }
    }

    pub fn snapshot(&self) -> Arc<TelemetrySnapshot> {
        self.snapshot
            .read()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|_| Arc::new(TelemetrySnapshot::default()))
    }

    pub fn send(&self, cmd: HubCommand) {
        let _ = self.tx.send(cmd);
    }

    /// Monotonically allocate a unique rule ID so rapid back-to-back UI quick-blocks
    /// within the same telemetry tick never collide and overwrite each other.
    pub fn next_rule_id(&self) -> u32 {
        let min_from_store = crate::core::rule_engine::get_rule_set().next_id().max(1);
        loop {
            let cur = self.next_rule_id_seq.load(Ordering::SeqCst);
            let alloc = cur.max(min_from_store);
            let next = alloc.saturating_add(1);
            if self
                .next_rule_id_seq
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return alloc;
            }
        }
    }
}

impl Drop for TelemetryHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1200);
            while !handle.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

struct PrevConnState {
    bytes_sent: u64,
    bytes_recv: u64,
    first_seen_ms: u64,
    last_seen_ms: u64,
    last_conn: LiveConnection,
}

fn run_hub_loop(
    mut cfg: AppConfig,
    shared_snap: Arc<RwLock<Arc<TelemetrySnapshot>>>,
    rx: Receiver<HubCommand>,
    stop: Arc<AtomicBool>,
) {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory_specifics(MemoryRefreshKind::everything());
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::everything(),
    );

    let mut disks = Disks::new_with_refreshed_list();
    let mut networks = Networks::new_with_refreshed_list();
    let mut components = Components::new_with_refreshed_list();
    let mut users = Users::new_with_refreshed_list();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    let logical_cores = sys.cpus().len().max(1);
    let physical_cores = sys.physical_core_count().unwrap_or(logical_cores);
    let cpu_topology = crate::tricorder::telemetry::detect_host_cpu_topology(&cpu_brand);
    let (core_kinds, p_core_count, e_core_count) =
        platform::detect_core_topology_with_physical(logical_cores, physical_cores, &cpu_brand);
    let (motherboard, bios) = platform::read_board_bios();

    let mut firewall = FirewallManager::new(RuleEngine::global());
    let mut net_mon = platform::create_net_monitor();
    let mut app_history = AppHistoryTracker::load_default();
    let mut flight_recorder = FlightRecorder::with_thresholds(
        cfg.flight_recorder_seconds,
        cfg.cpu_spike_threshold,
        cfg.gpu_spike_threshold,
    );

    let (cpu_sockets, l1_cache_bytes, l2_cache_bytes, l3_cache_bytes) =
        platform::read_cpu_cache_and_sockets();
    let hostname = System::host_name().unwrap_or_else(|| "localhost".to_string());
    let mut flight_archive = FlightArchiveManager::new(
        default_archive_dir(),
        cfg.flight_archive_enabled,
        cfg.flight_archive_max_days,
        cfg.flight_archive_max_mb,
        hostname.clone(),
    );
    let hardware = HardwareInfo {
        os_name: System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
        os_version: System::long_os_version()
            .or_else(System::os_version)
            .unwrap_or_default(),
        kernel_version: System::kernel_version().unwrap_or_default(),
        hostname,
        architecture: std::env::consts::ARCH.to_string(),
        cpu_brand,
        cpu_sockets,
        cpu_physical_cores: physical_cores,
        cpu_logical_cores: logical_cores,
        p_core_count,
        e_core_count,
        l1_cache_bytes,
        l2_cache_bytes,
        l3_cache_bytes,
        total_memory_bytes: sys.total_memory(),
        total_swap_bytes: sys.total_swap(),
        motherboard,
        bios,
        network_telemetry_mode: net_mon.mode_label(),
        firewall_backend: firewall.summary().backend_name,
    };

    // Ring buffers (linear legacy slices) + TMOG cascading peak-preserving LogTimeSeries
    let mut cpu_hist = RingSeries::new(HISTORY_LEN);
    let mut cpu_log = LogTimeSeries::tmog_default();
    let mut cpu_kernel_log = LogTimeSeries::tmog_default();
    let mut per_core_hist: Vec<RingSeries> =
        (0..logical_cores).map(|_| RingSeries::new(60)).collect();
    let mut per_core_log: Vec<LogTimeSeries> =
        (0..logical_cores).map(|_| LogTimeSeries::compact()).collect();
    let mut ram_hist = RingSeries::new(HISTORY_LEN);
    let mut ram_log = LogTimeSeries::tmog_default();
    let mut net_rx_hist = RingSeries::new(HISTORY_LEN);
    let mut net_tx_hist = RingSeries::new(HISTORY_LEN);
    let mut net_rx_log = LogTimeSeries::tmog_default();
    let mut net_tx_log = LogTimeSeries::tmog_default();
    let mut disk_r_hist = RingSeries::new(HISTORY_LEN);
    let mut disk_w_hist = RingSeries::new(HISTORY_LEN);
    let mut disk_r_log = LogTimeSeries::tmog_default();
    let mut disk_w_log = LogTimeSeries::tmog_default();
    let mut gpu_hist: Vec<RingSeries> = Vec::new();
    let mut gpu_log: Vec<LogTimeSeries> = Vec::new();
    // Per-GPU (3D, Copy, Video, Compute, Dedicated VRAM %, Shared VRAM %) LogTimeSeries
    let mut gpu_eng_log: Vec<[LogTimeSeries; 6]> = Vec::new();
    // Per-physical-disk (read_bps, write_bps, active_pct) LogTimeSeries
    let mut disk_per_dev_log: HashMap<String, [LogTimeSeries; 3]> = HashMap::new();
    let mut cached_hung_pids: HashSet<u32> = HashSet::new();
    let mut cached_parked_cores: Vec<bool> = vec![false; logical_cores];
    let mut cached_th_counts: HashMap<u32, (u32, u32)> = HashMap::new();
    let mut nic_hist: HashMap<String, (RingSeries, RingSeries, LogTimeSeries, LogTimeSeries)> =
        HashMap::new();
    let mut proc_hist: HashMap<
        ProcessIdentity,
        (RingSeries, RingSeries, LogTimeSeries, LogTimeSeries),
    > = HashMap::new();
    let mut app_rate_hist: HashMap<String, (RingSeries, LogTimeSeries)> = HashMap::new();
    let mut top_app_slots: Vec<String> = Vec::with_capacity(6);

    // Connection state tracker (active + closed history)
    let mut conn_state: HashMap<String, PrevConnState> = HashMap::new();
    let mut seen_conn_keys_for_history: HashSet<String> = HashSet::new();
    let mut dest_seen_counts: HashMap<String, u32> = HashMap::new();
    let mut total_connections_seen: u64 = 0;
    let mut rule_hit_totals: HashMap<u32, (u64, Option<u64>)> = HashMap::new();
    let mut rule_hit_seen_conns: HashSet<(u32, String)> = HashSet::new();
    let mut net_session_rx: u64 = 0;
    let mut net_session_tx: u64 = 0;

    // On-demand slow OS views executed asynchronously on worker threads (NEVER stall telemetry!)
    // Tuple: `(in_flight, loaded, entries)`
    let services_shared: Arc<RwLock<(bool, bool, Vec<ServiceEntry>)>> =
        Arc::new(RwLock::new((false, false, Vec::new())));
    let startup_shared: Arc<RwLock<(bool, bool, Vec<StartupEntry>)>> =
        Arc::new(RwLock::new((false, false, Vec::new())));
    let installed_shared: Arc<RwLock<(bool, bool, Vec<InstalledApp>)>> =
        Arc::new(RwLock::new((false, false, Vec::new())));
    let mut user_sessions_cache: Vec<UserSession> = platform::list_user_sessions();
    let smart_shared: Arc<RwLock<(bool, Vec<DriveSmartInfo>)>> =
        Arc::new(RwLock::new((false, Vec::new())));
    let mut suspended_pids: HashSet<u32> = HashSet::new();
    let mut last_pid_parents: Vec<(u32, Option<u32>)> = Vec::new();
    let mut affinity_store = AffinityRuleStore::load_default();
    let mut applied_affinity_ids: HashSet<ProcessIdentity> = HashSet::new();
    let async_feedback: Arc<RwLock<Option<(u64, bool, String)>>> = Arc::new(RwLock::new(None));

    // Initial DNS refresh on warm-up
    dns_cache::refresh_dns_cache();
    let self_pid = std::process::id();
    let mut last_tick_instant = Instant::now();
    let mut tick: u64 = 0;
    let mut last_feedback: Option<(u64, bool, String)> = None;
    let mut force_immediate_sample = true;

    while !stop.load(Ordering::Relaxed) {
        let interval = Duration::from_millis(cfg.refresh_interval_ms.clamp(250, 5000));
        let wait_until = last_tick_instant + interval;

        // Drain UI commands responsively (~50ms polling so rule clicks feel instant!)
        // WITHOUT forcing out-of-cadence telemetry samples (preserves exact rate & LogTimeSeries timing!).
        loop {
            if stop.load(Ordering::Relaxed) {
                flight_archive.flush_now();
                let _ = app_history.save();
                return;
            }
            let remaining = if force_immediate_sample {
                Duration::ZERO
            } else {
                wait_until.saturating_duration_since(Instant::now())
            };
            let slice = remaining.min(Duration::from_millis(50));
            match rx.recv_timeout(slice) {
                Ok(cmd) => {
                    let fb = handle_command(
                        cmd,
                        &mut cfg,
                        &mut firewall,
                        &mut conn_state,
                        &mut rule_hit_totals,
                        &mut rule_hit_seen_conns,
                        &services_shared,
                        &startup_shared,
                        &installed_shared,
                        &mut user_sessions_cache,
                        &smart_shared,
                        &async_feedback,
                        &mut suspended_pids,
                        &last_pid_parents,
                        &mut app_history,
                        &mut flight_recorder,
                        &mut flight_archive,
                        &mut affinity_store,
                        &mut applied_affinity_ids,
                    );
                    if let Some((ok, msg)) = fb {
                        last_feedback = Some((current_timestamp_ms(), ok, msg));
                    }
                    // Immediately mirror rule/flight/feedback updates into `shared_snap`
                    // without advancing `tick` or injecting skewed sub-interval samples!
                    if tick > 0 {
                        let cur = shared_snap.read().ok().map(|g| (**g).clone());
                        if let Some(mut patched) = cur {
                            let fw_sum = firewall.summary();
                            patched.rules = firewall.engine.get_rules();
                            patched.rule_states = firewall.all_states();
                            patched.rule_hits = patched
                                .rules
                                .iter()
                                .filter_map(|r| {
                                    let prev_active = patched
                                        .rule_hits
                                        .get(&r.rule_id)
                                        .map(|h| h.active_matches)
                                        .unwrap_or(0);
                                    rule_hit_totals.get(&r.rule_id).map(|&(total, last)| {
                                        (
                                            r.rule_id,
                                            RuleHitStats {
                                                active_matches: prev_active,
                                                total_hits: total,
                                                last_hit_ms: last,
                                            },
                                        )
                                    })
                                })
                                .collect();
                            patched.firewall_events = firewall.events();
                            patched.firewall_summary = fw_sum;
                            patched.sockets_killed = firewall.sockets_killed;
                            patched.flight_recording = flight_recorder.recording;
                            patched.flight_capacity = flight_recorder.capacity();
                            patched.flight_gpu_spike_threshold = flight_recorder.gpu_spike_threshold;
                            patched.flight_archive = flight_archive.status();
                            patched.flight_frames = flight_recorder.snapshot_frames();
                            patched.refresh_interval_ms = cfg.refresh_interval_ms;
                            patched.user_sessions = user_sessions_cache.clone();
                            patched.affinity_rules = affinity_store.all().to_vec();
                            for pr in &mut patched.processes {
                                if suspended_pids.contains(&pr.pid) {
                                    pr.status = "Suspended".to_string();
                                } else if pr.status == "Suspended" {
                                    pr.status = "Running".to_string();
                                }
                            }
                            let (hist_since, hist_entries) = app_history.snapshot();
                            patched.app_history_since_ms = hist_since;
                            patched.app_history = hist_entries;
                            if let Some(af) = async_feedback.write().ok().and_then(|mut g| g.take()) {
                                last_feedback = Some(af);
                            }
                            patched.last_feedback = last_feedback.clone();
                            for pr in &mut patched.processes {
                                if suspended_pids.contains(&pr.pid) {
                                    pr.status = "Suspended".to_string();
                                }
                            }
                            if let Ok(mut w) = shared_snap.write() {
                                *w = Arc::new(patched);
                            }
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(af) = async_feedback.write().ok().and_then(|mut g| g.take()) {
                        last_feedback = Some(af);
                    }
                    if force_immediate_sample || Instant::now() >= wait_until {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = app_history.save();
                    return;
                }
            }
        }
        force_immediate_sample = false;

        let now_inst = Instant::now();
        let dt_secs = now_inst
            .duration_since(last_tick_instant)
            .as_secs_f64()
            .clamp(0.1, 10.0);
        last_tick_instant = now_inst;
        tick += 1;
        let now_ms = current_timestamp_ms();

        // 1. Reap expired temporary firewall rules & refresh pending app/domain filters
        firewall.tick_maintenance();

        // 2. Refresh DNS cache periodically (internally rate-limited to 4s)
        dns_cache::refresh_dns_cache();

        // 3. Refresh system telemetry via sysinfo
        sys.refresh_cpu_specifics(CpuRefreshKind::everything());
        sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet),
        );
        networks.refresh(true);
        if tick % 5 == 1 {
            disks.refresh(true);
            components.refresh(true);
        }
        if tick % 15 == 1 {
            users.refresh();
        }

        // CPU metrics
        let cpu_global = sys.global_cpu_usage().clamp(0.0, 100.0);
        let per_core_pct: Vec<f32> = sys
            .cpus()
            .iter()
            .map(|c| c.cpu_usage().clamp(0.0, 100.0))
            .collect();
        let per_core_freq: Vec<u64> = sys.cpus().iter().map(|c| c.frequency()).collect();
        let cpu_freq_mhz = if !per_core_freq.is_empty() {
            per_core_freq.iter().sum::<u64>() / per_core_freq.len() as u64
        } else {
            0
        };
        cpu_hist.push(cpu_global);
        cpu_log.push(now_ms, cpu_global);
        let sys_perf = platform::sample_system_perf_counters();
        let cpu_kernel_pct = sys_perf.kernel_cpu_pct.map(|k| k.min(cpu_global));
        if let Some(kp) = cpu_kernel_pct {
            cpu_kernel_log.push(now_ms, kp);
        }
        for (i, &pct) in per_core_pct.iter().enumerate() {
            if let Some(s) = per_core_hist.get_mut(i) {
                s.push(pct);
            }
            if let Some(ls) = per_core_log.get_mut(i) {
                ls.push(now_ms, pct);
            }
        }

        // Memory
        let ram_total = sys.total_memory();
        let ram_used = sys.used_memory();
        let ram_avail = sys.available_memory();
        let ram_pct = if ram_total > 0 {
            (ram_used as f64 / ram_total as f64 * 100.0) as f32
        } else {
            0.0
        };
        ram_hist.push(ram_pct);
        ram_log.push(now_ms, ram_pct);

        // Multi-GPU
        let gpus = platform::sample_gpus();
        while gpu_hist.len() < gpus.len() {
            gpu_hist.push(RingSeries::new(HISTORY_LEN));
        }
        while gpu_log.len() < gpus.len() {
            gpu_log.push(LogTimeSeries::tmog_default());
        }
        while gpu_eng_log.len() < gpus.len() {
            gpu_eng_log.push([
                LogTimeSeries::compact(),
                LogTimeSeries::compact(),
                LogTimeSeries::compact(),
                LogTimeSeries::compact(),
                LogTimeSeries::compact(),
                LogTimeSeries::compact(),
            ]);
        }
        for (i, g) in gpus.iter().enumerate() {
            let u = g.utilization_pct.unwrap_or(0.0);
            if let Some(series) = gpu_hist.get_mut(i) {
                series.push(u);
            }
            if let Some(lseries) = gpu_log.get_mut(i) {
                lseries.push(now_ms, u);
            }
            if let Some(engs) = gpu_eng_log.get_mut(i) {
                engs[0].push(now_ms, g.engine_3d_pct.unwrap_or(0.0));
                engs[1].push(now_ms, g.engine_copy_pct.unwrap_or(0.0));
                engs[2].push(now_ms, g.engine_video_pct.unwrap_or(0.0));
                engs[3].push(now_ms, g.engine_compute_pct.unwrap_or(0.0));
                let vp = if g.vram_total_bytes > 0 {
                    (g.vram_used_bytes as f64 / g.vram_total_bytes as f64 * 100.0).clamp(0.0, 100.0)
                        as f32
                } else {
                    0.0
                };
                engs[4].push(now_ms, vp);
                let sp = if g.shared_total_bytes > 0 {
                    (g.shared_used_bytes as f64 / g.shared_total_bytes as f64 * 100.0)
                        .clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                engs[5].push(now_ms, sp);
            }
        }

        // Network interfaces (real adapter throughput!)
        let mut nics = Vec::new();
        let mut net_total_rx_bps = 0.0f64;
        let mut net_total_tx_bps = 0.0f64;
        for (name, data) in networks.iter() {
            let rx_d = data.received();
            let tx_d = data.transmitted();
            let rx_rate = rx_d as f64 / dt_secs;
            let tx_rate = tx_d as f64 / dt_secs;
            let lower = name.to_lowercase();
            let is_loopback_nic = lower.contains("loopback") || lower == "lo" || lower == "lo0";
            if !is_loopback_nic {
                net_total_rx_bps += rx_rate;
                net_total_tx_bps += tx_rate;
                net_session_rx = net_session_rx.saturating_add(rx_d);
                net_session_tx = net_session_tx.saturating_add(tx_d);
            }
            let (rh, th, rl, tl) = nic_hist.entry(name.clone()).or_insert_with(|| {
                (
                    RingSeries::new(HISTORY_LEN),
                    RingSeries::new(HISTORY_LEN),
                    LogTimeSeries::tmog_default(),
                    LogTimeSeries::tmog_default(),
                )
            });
            rh.push(rx_rate as f32);
            th.push(tx_rate as f32);
            rl.push(now_ms, rx_rate as f32);
            tl.push(now_ms, tx_rate as f32);
            let ips: Vec<String> = data
                .ip_networks()
                .iter()
                .map(|n| format!("{}/{}", n.addr, n.prefix))
                .collect();
            nics.push(NicMetric {
                name: name.clone(),
                mac: data.mac_address().to_string(),
                ips,
                rx_rate_bps: rx_rate,
                tx_rate_bps: tx_rate,
                total_rx_bytes: data.total_received(),
                total_tx_bytes: data.total_transmitted(),
                packets_rx: data.total_packets_received(),
                packets_tx: data.total_packets_transmitted(),
                errors_rx: data.total_errors_on_received(),
                errors_tx: data.total_errors_on_transmitted(),
                rx_history: rh.as_vec(),
                tx_history: th.as_vec(),
                rx_log: rl.snapshot(),
                tx_log: tl.snapshot(),
            });
        }
        // Prune removed virtual/VPN/USB NIC histories so memory never grows unboundedly.
        let active_nic_names: HashSet<&str> = nics.iter().map(|n| n.name.as_str()).collect();
        nic_hist.retain(|k, _| active_nic_names.contains(k.as_str()));
        nics.sort_by(|a, b| {
            (b.rx_rate_bps + b.tx_rate_bps)
                .partial_cmp(&(a.rx_rate_bps + a.tx_rate_bps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.total_rx_bytes.cmp(&a.total_rx_bytes))
        });
        net_rx_hist.push(net_total_rx_bps as f32);
        net_tx_hist.push(net_total_tx_bps as f32);
        net_rx_log.push(now_ms, net_total_rx_bps as f32);
        net_tx_log.push(now_ms, net_total_tx_bps as f32);

        // Disks
        let disk_list: Vec<DiskMetric> = disks
            .iter()
            .map(|d| {
                let total = d.total_space();
                let avail = d.available_space();
                DiskMetric {
                    name: d.name().to_string_lossy().into_owned(),
                    mount_point: d.mount_point().to_string_lossy().into_owned(),
                    file_system: d.file_system().to_string_lossy().into_owned(),
                    kind: format!("{:?}", d.kind()),
                    is_removable: d.is_removable(),
                    total_bytes: total,
                    available_bytes: avail,
                    used_bytes: total.saturating_sub(avail),
                }
            })
            .collect();

        // Build quick PID -> (name, path) map from sysinfo
        let mut pid_meta: HashMap<u32, (String, String)> = HashMap::with_capacity(sys.processes().len());
        pid_meta.insert(0, ("System Idle".to_string(), String::new()));
        #[cfg(windows)]
        pid_meta.insert(4, ("System".to_string(), String::new()));
        for (pid, p) in sys.processes() {
            pid_meta.insert(
                pid.as_u32(),
                (
                    p.name().to_string_lossy().into_owned(),
                    p.exe()
                        .map(|e| e.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            );
        }

        // 4. Poll live network connections, refine direction against LISTEN sockets & enrich
        let mut raw_conns = net_mon.poll_connections();
        platform::resolve_listener_directions(&mut raw_conns);
        let mut current_keys: HashSet<String> = HashSet::with_capacity(raw_conns.len());
        let mut pid_net_stats: HashMap<u32, (u64, u64, f64, f64, usize, HashSet<String>, u64, u64, u64)> =
            HashMap::new();
        let mut rule_active_counts: HashMap<u32, usize> = HashMap::new();

        for rc in raw_conns {
            current_keys.insert(rc.key.clone());
            let (pname, ppath) = pid_meta
                .get(&rc.pid)
                .cloned()
                .unwrap_or_else(|| (format!("PID:{}", rc.pid), String::new()));

            let domain = if rc.remote_port != 0 {
                let d = dns_cache::get_dns_name(&rc.remote_ip);
                if d.is_none() && cfg.reverse_dns_enabled {
                    dns_cache::enqueue_reverse_dns(&rc.remote_ip);
                }
                d
            } else {
                None
            };
            let is_local = dns_cache::is_local_or_private_ip(&rc.remote_ip);
            let provider = dns_cache::infer_provider_from_ip(&rc.remote_ip)
                .unwrap_or(if is_local { "Local" } else { "External" })
                .to_string();

            let (tx_delta, rx_delta, first_seen) = if let Some(prev) = conn_state.get(&rc.key) {
                (
                    rc.bytes_sent.saturating_sub(prev.bytes_sent),
                    rc.bytes_recv.saturating_sub(prev.bytes_recv),
                    prev.first_seen_ms,
                )
            } else {
                (0, 0, now_ms)
            };
            let tx_rate = tx_delta as f64 / dt_secs;
            let rx_rate = rx_delta as f64 / dt_secs;

            let fq = FlowQuery {
                process_name: &pname,
                process_path: &ppath,
                remote_ip: &rc.remote_ip,
                remote_port: rc.remote_port,
                remote_domain: domain.as_deref(),
                protocol: rc.protocol,
                direction: rc.direction,
            };
            let matched = firewall.engine.evaluate_flow(&fq);
            if let Some(ref mr) = matched {
                if rc.state.is_active() {
                    *rule_active_counts.entry(mr.rule_id).or_insert(0) += 1;
                }
                if rule_hit_seen_conns.insert((mr.rule_id, rc.key.clone())) {
                    let ent = rule_hit_totals.entry(mr.rule_id).or_insert((0, None));
                    ent.0 = ent.0.saturating_add(1);
                    ent.1 = Some(now_ms);
                }
            }
            let is_new_for_hist =
                !rc.state.is_listening() && seen_conn_keys_for_history.insert(rc.key.clone());
            let seen_count = if !rc.state.is_listening() && rc.remote_port != 0 {
                if is_new_for_hist {
                    total_connections_seen = total_connections_seen.saturating_add(1);
                    if dest_seen_counts.len() > 16_384 && !dest_seen_counts.contains_key(&rc.remote_ip) {
                        dest_seen_counts.retain(|_, v| *v > 1);
                    }
                    let c_ref = dest_seen_counts.entry(rc.remote_ip.clone()).or_insert(0);
                    *c_ref = c_ref.saturating_add(1);
                    *c_ref
                } else {
                    dest_seen_counts.get(&rc.remote_ip).copied().unwrap_or(1)
                }
            } else {
                0
            };
            let service_name = if rc.remote_port != 0 {
                platform::port_service_name(rc.remote_port, rc.protocol)
                    .or_else(|| platform::port_service_name(rc.local_port, rc.protocol))
                    .map(str::to_string)
            } else {
                platform::port_service_name(rc.local_port, rc.protocol).map(str::to_string)
            };
            let dns_tag = if rc.state.is_listening() {
                None
            } else {
                dns_cache::classify_dns_tag(
                    &rc.remote_ip,
                    rc.remote_port,
                    domain.as_deref(),
                    is_local,
                    &pname,
                )
            };
            let remote_aliases = if rc.remote_port != 0 {
                dns_cache::get_all_dns_names(&rc.remote_ip)
            } else {
                Vec::new()
            };

            if !rc.state.is_listening() && rc.remote_port != 0 {
                let ent = pid_net_stats.entry(rc.pid).or_insert_with(|| {
                    (0, 0, 0.0, 0.0, 0, HashSet::new(), 0, 0, 0)
                });
                ent.0 = ent.0.saturating_add(rc.bytes_sent);
                ent.1 = ent.1.saturating_add(rc.bytes_recv);
                ent.2 += tx_rate;
                ent.3 += rx_rate;
                if rc.state.is_active() {
                    ent.4 += 1;
                }
                ent.5.insert(rc.remote_ip.clone());
                ent.6 = ent.6.saturating_add(tx_delta);
                ent.7 = ent.7.saturating_add(rx_delta);
                if is_new_for_hist {
                    ent.8 += 1;
                }
            }

            let lc = LiveConnection {
                key: rc.key.clone(),
                pid: rc.pid,
                process_name: pname,
                process_path: ppath,
                protocol: rc.protocol,
                ip_version: rc.ip_version,
                local_ip: rc.local_ip,
                local_port: rc.local_port,
                remote_ip: rc.remote_ip,
                remote_port: rc.remote_port,
                remote_domain: domain,
                provider,
                is_local,
                state: rc.state,
                direction: rc.direction,
                bytes_sent: rc.bytes_sent,
                bytes_recv: rc.bytes_recv,
                tx_rate_bps: tx_rate,
                rx_rate_bps: rx_rate,
                rtt_ms: rc.rtt_ms,
                encryption: platform::infer_encryption_from_port(
                    rc.remote_port,
                    rc.local_port,
                    rc.protocol,
                ),
                has_byte_telemetry: rc.has_byte_telemetry,
                matched_rule_id: matched.as_ref().map(|r| r.rule_id),
                matched_rule_action: matched.as_ref().map(|r| r.action),
                service_name,
                dns_tag,
                seen_count,
                remote_aliases,
                first_seen_ms: first_seen,
                last_seen_ms: now_ms,
                active: rc.state.is_active(),
            };
            conn_state.insert(
                rc.key,
                PrevConnState {
                    bytes_sent: rc.bytes_sent,
                    bytes_recv: rc.bytes_recv,
                    first_seen_ms: first_seen,
                    last_seen_ms: now_ms,
                    last_conn: lc,
                },
            );
        }

        // Mark vanished connections closed; retain recent closed for 5 minutes (capped at max_flows)
        let max_keep = cfg.max_flows_displayed.clamp(200, 10_000);
        for (k, st) in conn_state.iter_mut() {
            if !current_keys.contains(k) {
                st.last_conn.active = false;
                st.last_conn.tx_rate_bps = 0.0;
                st.last_conn.rx_rate_bps = 0.0;
                if st.last_conn.state.is_active() {
                    st.last_conn.state = platform::SocketState::Closed;
                }
            }
        }
        conn_state.retain(|_, st| {
            st.last_conn.active || now_ms.saturating_sub(st.last_seen_ms) < 300_000
        });
        if conn_state.len() > max_keep {
            let mut closed_keys: Vec<(String, u64)> = conn_state
                .iter()
                .filter(|(_, v)| !v.last_conn.active)
                .map(|(k, v)| (k.clone(), v.last_seen_ms))
                .collect();
            closed_keys.sort_by_key(|(_, ts)| *ts);
            let to_drop = conn_state.len().saturating_sub(max_keep);
            for (k, _) in closed_keys.into_iter().take(to_drop) {
                conn_state.remove(&k);
            }
        }
        if seen_conn_keys_for_history.len() > 50_000 {
            seen_conn_keys_for_history.clear();
        }
        if rule_hit_seen_conns.len() > 50_000 {
            rule_hit_seen_conns.retain(|(_, k)| current_keys.contains(k));
        }

        let mut connections: Vec<LiveConnection> =
            conn_state.values().map(|s| s.last_conn.clone()).collect();
        connections.sort_by(|a, b| a.key.cmp(&b.key));

        let mut active_tcp_count = 0usize;
        let mut active_udp_count = 0usize;
        let mut listening_count = 0usize;
        let mut established_count = 0usize;
        let mut inbound_count = 0usize;
        let mut outbound_count = 0usize;
        for c in &connections {
            if !c.active {
                continue;
            }
            if c.state.is_listening() {
                listening_count += 1;
            } else {
                match c.protocol {
                    ProtocolType::Tcp => active_tcp_count += 1,
                    ProtocolType::Udp => active_udp_count += 1,
                    _ => {}
                }
                match c.direction {
                    crate::types::Direction::Inbound => inbound_count += 1,
                    crate::types::Direction::Outbound | crate::types::Direction::Bidirectional => {
                        outbound_count += 1
                    }
                }
                if c.state == platform::SocketState::Established {
                    established_count += 1;
                }
            }
        }

        // 5. Build AppNetSummary & RemoteDestSummary
        let mut app_map: HashMap<String, AppNetSummary> = HashMap::new();
        let mut dest_map: HashMap<String, (RemoteDestSummary, f32, u32, f64)> = HashMap::new();

        for c in &connections {
            if c.state.is_listening()
                || c.remote_port == 0
                || c.state == platform::SocketState::TimeWait
            {
                continue;
            }
            let akey = if !c.process_path.is_empty() {
                c.process_path.to_lowercase()
            } else {
                c.process_name.to_lowercase()
            };
            let aent = app_map.entry(akey.clone()).or_insert_with(|| AppNetSummary {
                app_key: akey,
                name: c.process_name.clone(),
                exe_path: c.process_path.clone(),
                pids: Vec::new(),
                active_connections: 0,
                unique_ips: Vec::new(),
                bytes_sent: 0,
                bytes_recv: 0,
                tx_rate_bps: 0.0,
                rx_rate_bps: 0.0,
                has_block_rule: false,
                has_byte_telemetry: false,
            });
            if !aent.pids.contains(&c.pid) {
                aent.pids.push(c.pid);
            }
            if c.active {
                aent.active_connections += 1;
            }
            if !aent.unique_ips.contains(&c.remote_ip) {
                aent.unique_ips.push(c.remote_ip.clone());
            }
            aent.bytes_sent = aent.bytes_sent.saturating_add(c.bytes_sent);
            aent.bytes_recv = aent.bytes_recv.saturating_add(c.bytes_recv);
            aent.tx_rate_bps += c.tx_rate_bps;
            aent.rx_rate_bps += c.rx_rate_bps;
            aent.has_byte_telemetry |= c.has_byte_telemetry;
            if c.matched_rule_action == Some(RuleAction::Block) {
                aent.has_block_rule = true;
            }

            let display_label = c
                .remote_domain
                .clone()
                .unwrap_or_else(|| c.remote_ip.clone());
            let (dent, rtt_sum, rtt_cnt, top_score) = dest_map
                .entry(c.remote_ip.clone())
                .or_insert_with(|| {
                    (
                        RemoteDestSummary {
                            remote_ip: c.remote_ip.clone(),
                            domain: c.remote_domain.clone(),
                            display_label,
                            provider: c.provider.clone(),
                            is_local: c.is_local,
                            apps: Vec::new(),
                            top_app_path: c.process_path.clone(),
                            ports: Vec::new(),
                            active_connections: 0,
                            seen_count: dest_seen_counts.get(&c.remote_ip).copied().unwrap_or(1),
                            bytes_sent: 0,
                            bytes_recv: 0,
                            tx_rate_bps: 0.0,
                            rx_rate_bps: 0.0,
                            avg_rtt_ms: None,
                            is_blocked_any: false,
                        },
                        0.0,
                        0,
                        -1.0,
                    )
                });
            if dent.domain.is_none() {
                if let Some(ref dom) = c.remote_domain {
                    dent.domain = Some(dom.clone());
                    dent.display_label = dom.clone();
                }
            }
            if !dent.apps.contains(&c.process_name) {
                dent.apps.push(c.process_name.clone());
            }
            let score = c.tx_rate_bps
                + c.rx_rate_bps
                + c.bytes_sent.saturating_add(c.bytes_recv) as f64 * 0.001;
            if score > *top_score {
                *top_score = score;
                if !c.process_path.is_empty() {
                    dent.top_app_path = c.process_path.clone();
                }
                if let Some(pos) = dent.apps.iter().position(|n| n == &c.process_name) {
                    if pos != 0 {
                        dent.apps.swap(0, pos);
                    }
                }
            }
            if !dent.ports.contains(&c.remote_port) {
                dent.ports.push(c.remote_port);
            }
            if c.active {
                dent.active_connections += 1;
            }
            dent.bytes_sent = dent.bytes_sent.saturating_add(c.bytes_sent);
            dent.bytes_recv = dent.bytes_recv.saturating_add(c.bytes_recv);
            dent.tx_rate_bps += c.tx_rate_bps;
            dent.rx_rate_bps += c.rx_rate_bps;
            if let Some(r) = c.rtt_ms {
                *rtt_sum += r;
                *rtt_cnt += 1;
            }
            if c.matched_rule_action == Some(RuleAction::Block) {
                dent.is_blocked_any = true;
            }
        }

        let mut app_summaries: Vec<AppNetSummary> = app_map.into_values().collect();
        app_summaries.sort_by(|a, b| {
            (b.tx_rate_bps + b.rx_rate_bps)
                .partial_cmp(&(a.tx_rate_bps + a.rx_rate_bps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.bytes_sent
                        .saturating_add(b.bytes_recv)
                        .cmp(&a.bytes_sent.saturating_add(a.bytes_recv))
                })
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.app_key.cmp(&b.app_key))
        });

        // Update per-app rate timelines with slot-stable top-6 assignment (so series colors &
        // legend order don't flicker on transient rate noise or ties).
        let mut per_name_stats: std::collections::BTreeMap<String, (f64, u64, usize)> =
            std::collections::BTreeMap::new();
        for a in app_summaries.iter().take(16) {
            let entry = per_name_stats.entry(a.name.clone()).or_insert((0.0, 0, 0));
            entry.0 += a.tx_rate_bps + a.rx_rate_bps;
            entry.1 = entry.1.saturating_add(a.bytes_sent.saturating_add(a.bytes_recv));
            entry.2 += a.active_connections;
        }
        for (name, (rate_f64, _, _)) in &per_name_stats {
            let (series, lseries) = app_rate_hist
                .entry(name.clone())
                .or_insert_with(|| (RingSeries::new(HISTORY_LEN), LogTimeSeries::compact()));
            let rate = *rate_f64 as f32;
            series.push(rate);
            lseries.push(now_ms, rate);
        }
        for (name, (series, lseries)) in app_rate_hist.iter_mut() {
            if !per_name_stats.contains_key(name) {
                series.push(0.0);
                lseries.push(now_ms, 0.0);
            }
        }
        app_rate_hist.retain(|k, (v, _)| per_name_stats.contains_key(k) || v.max() > 0.0);

        let timeline_score = |name: &str| -> f64 {
            let avg_rate = app_rate_hist
                .get(name)
                .map(|(s, _)| s.avg() as f64)
                .unwrap_or(0.0);
            let (_, bytes, conns) = per_name_stats.get(name).copied().unwrap_or((0.0, 0, 0));
            avg_rate + (bytes as f64) * 0.0005 + (conns as f64) * 5.0
        };
        top_app_slots.retain(|n| app_rate_hist.contains_key(n));
        let mut candidate_names: Vec<String> = per_name_stats
            .keys()
            .filter(|n| app_rate_hist.contains_key(*n) && !top_app_slots.contains(*n))
            .cloned()
            .collect();
        candidate_names.sort_by(|a, b| {
            timeline_score(b)
                .partial_cmp(&timeline_score(a))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
        while top_app_slots.len() < 6 {
            if let Some(next) = candidate_names.first().cloned() {
                candidate_names.remove(0);
                top_app_slots.push(next);
            } else {
                break;
            }
        }
        if top_app_slots.len() == 6 {
            if let Some(best_new) = candidate_names.first() {
                let best_score = timeline_score(best_new);
                if let Some((weak_idx, weak_score)) = top_app_slots
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (i, timeline_score(n)))
                    .min_by(|a, b| {
                        a.1.partial_cmp(&b.1)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| b.0.cmp(&a.0))
                    })
                {
                    let weak_inactive = !per_name_stats.contains_key(&top_app_slots[weak_idx])
                        && weak_score < 10.0;
                    if (weak_inactive && best_score > 0.0)
                        || best_score > weak_score * 1.5 + 2048.0
                    {
                        top_app_slots[weak_idx] = best_new.clone();
                    }
                }
            }
        }

        let top_app_timelines: Vec<(String, Vec<f32>)> = top_app_slots
            .iter()
            .filter_map(|name| {
                app_rate_hist
                    .get(name)
                    .map(|(s, _)| (name.clone(), s.as_vec()))
            })
            .collect();
        let top_app_log: Vec<(String, LogSeriesSnapshot)> = top_app_slots
            .iter()
            .filter_map(|name| {
                app_rate_hist
                    .get(name)
                    .map(|(_, ls)| (name.clone(), ls.snapshot()))
            })
            .collect();

        let mut dest_summaries: Vec<RemoteDestSummary> = dest_map
            .into_values()
            .map(|(mut d, rtt_sum, rtt_cnt, _)| {
                if rtt_cnt > 0 {
                    d.avg_rtt_ms = Some(rtt_sum / rtt_cnt as f32);
                }
                d.ports.sort_unstable();
                d
            })
            .collect();
        dest_summaries.sort_by(|a, b| {
            (b.tx_rate_bps + b.rx_rate_bps)
                .partial_cmp(&(a.tx_rate_bps + a.rx_rate_bps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.bytes_sent
                        .saturating_add(b.bytes_recv)
                        .cmp(&a.bytes_sent.saturating_add(a.bytes_recv))
                })
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.remote_ip.cmp(&b.remote_ip))
        });

        // 6. Build RichProcess rows (with persistent ProcessIdentity!) + update AppHistory
        let rules = firewall.engine.get_rules();
        let mut disk_total_read_bps = 0.0f64;
        let mut disk_total_write_bps = 0.0f64;
        let mut live_identities: HashSet<ProcessIdentity> =
            HashSet::with_capacity(sys.processes().len());
        let mut processes = Vec::with_capacity(sys.processes().len());
        let mut self_usage = SelfUsage {
            pid: self_pid,
            ..Default::default()
        };
        let norm_div = logical_cores as f32;
        if tick % 2 == 1 {
            cached_hung_pids = platform::sample_hung_pids();
            cached_parked_cores = platform::sample_parked_cores(logical_cores);
            cached_th_counts = platform::sample_process_thread_handle_counts();
        }

        for (pid, p) in sys.processes() {
            let pid_u = pid.as_u32();
            let identity = ProcessIdentity {
                pid: pid_u,
                start_time: p.start_time(),
            };
            live_identities.insert(identity);
            let name = p.name().to_string_lossy().into_owned();
            let exe_path = p
                .exe()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cmdline = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let user_name = p
                .user_id()
                .and_then(|uid| users.get_user_by_id(uid))
                .map(|u| u.name().to_string())
                .unwrap_or_default();

            // Normalize CPU % to 0..100 overall system scale (matching Windows Task Manager & TMOG)
            let cpu_pct = (p.cpu_usage() / norm_div).clamp(0.0, 100.0);
            let mem = p.memory();
            let du = p.disk_usage();
            let dr_bps = du.read_bytes as f64 / dt_secs;
            let dw_bps = du.written_bytes as f64 / dt_secs;
            disk_total_read_bps += dr_bps;
            disk_total_write_bps += dw_bps;

            let (ns, nr, ntx, nrx, nconns, nips, ntx_d, nrx_d, nnew_c) =
                if let Some(st) = pid_net_stats.get(&pid_u) {
                    (
                        st.0,
                        st.1,
                        st.2,
                        st.3,
                        st.4,
                        st.5.iter().cloned().collect::<Vec<_>>(),
                        st.6,
                        st.7,
                        st.8,
                    )
                } else {
                    (0, 0, 0.0, 0.0, 0, Vec::new(), 0, 0, 0)
                };

            let (ch, nh, cl, nl) = proc_hist.entry(identity).or_insert_with(|| {
                (
                    RingSeries::new(60),
                    RingSeries::new(60),
                    LogTimeSeries::new(32),
                    LogTimeSeries::new(32),
                )
            });
            ch.push(cpu_pct);
            nh.push((ntx + nrx) as f32);
            cl.push(now_ms, cpu_pct);
            nl.push(now_ms, (ntx + nrx) as f32);

            let mut has_block = false;
            let mut has_allow = false;
            let name_l = name.to_lowercase();
            let path_l = exe_path.to_lowercase();
            for r in &rules {
                if !r.enabled || r.is_expired() || r.is_global_app() {
                    continue;
                }
                let rp = r.process_path.to_lowercase();
                if (!rp.is_empty() && (path_l.contains(&rp) || name_l.contains(&rp)))
                    || (!r.process_name.is_empty() && r.process_name.to_lowercase() == name_l)
                {
                    match r.action {
                        RuleAction::Block => has_block = true,
                        RuleAction::Allow => has_allow = true,
                    }
                }
            }

            let is_self = pid_u == self_pid;
            if is_self {
                self_usage = SelfUsage {
                    pid: pid_u,
                    cpu_pct,
                    memory_bytes: mem,
                };
            }

            // Record into persistent AppHistory
            app_history.record_sample(
                &name,
                &exe_path,
                (p.cpu_usage() as f64 / 100.0) * dt_secs,
                mem,
                du.read_bytes,
                du.written_bytes,
                ntx_d,
                nrx_d,
                nnew_c,
                &nips,
                dt_secs,
            );

            let sys_up = System::uptime();
            let raw_rt = p.run_time();
            let safe_run_time = if p.start_time() == 0 || (sys_up > 0 && raw_rt > sys_up + 86_400) {
                0
            } else {
                raw_rt
            };

            processes.push(RichProcess {
                identity,
                pid: pid_u,
                parent_pid: p.parent().map(|pp| pp.as_u32()),
                name,
                exe_path,
                cmdline,
                user: user_name,
                status: if suspended_pids.contains(&pid_u) {
                    "Suspended".to_string()
                } else {
                    format!("{:?}", p.status())
                },
                cpu_pct,
                memory_bytes: mem,
                virtual_memory_bytes: p.virtual_memory(),
                disk_read_bps: dr_bps,
                disk_write_bps: dw_bps,
                disk_read_total: du.total_read_bytes,
                disk_write_total: du.total_written_bytes,
                net_tx_bps: ntx,
                net_rx_bps: nrx,
                net_sent_total: ns,
                net_recv_total: nr,
                active_connections: nconns,
                unique_remote_ips: nips.len(),
                run_time_secs: safe_run_time,
                thread_count: cached_th_counts.get(&pid_u).map(|t| t.0).unwrap_or(0),
                handle_count: cached_th_counts.get(&pid_u).map(|t| t.1).unwrap_or(0),
                is_hung: cached_hung_pids.contains(&pid_u),
                priority: None, // fetched lazily in Process Inspector to save OpenProcess calls
                has_block_rule: has_block,
                has_allow_rule: has_allow,
                is_self,
                cpu_history: ch.as_vec(),
                net_history: nh.as_vec(),
                cpu_log: cl.snapshot(),
                net_log: nl.snapshot(),
            });
        }
        proc_hist.retain(|id, _| live_identities.contains(id));
        applied_affinity_ids.retain(|id| live_identities.contains(id));
        if !affinity_store.all().is_empty() {
            for pr in &processes {
                if pr.pid == 0 || pr.pid == 4 || applied_affinity_ids.contains(&pr.identity) {
                    continue;
                }
                if let Some(rule) = affinity_store.get(&pr.name) {
                    if rule.enabled && !rule.preset.is_default() {
                        let sys_mask = platform::get_process_affinity(pr.pid)
                            .map(|(_, s)| s)
                            .unwrap_or_else(|| cpu_topology.all_logical_mask());
                        if let Some(mask) = rule.preset.resolve_mask(&cpu_topology, sys_mask) {
                            match platform::set_process_affinity(pr.pid, mask) {
                                Ok(()) => {
                                    tracing::info!(
                                        "[AffinityRule] Auto-applied {} (0x{:X}) to '{}' (PID {})",
                                        rule.preset.short_label(&cpu_topology),
                                        mask,
                                        pr.name,
                                        pr.pid
                                    );
                                }
                                Err(e) => {
                                    tracing::debug!(
                                        "[AffinityRule] Could not auto-apply affinity to '{}' (PID {}): {e}",
                                        pr.name,
                                        pr.pid
                                    );
                                }
                            }
                        }
                    }
                    applied_affinity_ids.insert(pr.identity);
                }
            }
        }
        let live_pid_set: HashSet<u32> = processes.iter().map(|pr| pr.pid).collect();
        suspended_pids.retain(|pid| live_pid_set.contains(pid));
        last_pid_parents = processes
            .iter()
            .map(|pr| (pr.pid, pr.parent_pid))
            .collect();

        // Prefer true hardware \PhysicalDisk PDH counters over GetProcessIoCounters (which mixes pipes/sockets)
        let raw_phys_disks = platform::sample_physical_disks();
        let mut disk_io_is_hardware = false;
        let mut physical_disks: Vec<PhysicalDiskPerf> = Vec::new();
        for pd in raw_phys_disks {
            if pd.instance.eq_ignore_ascii_case("_total") {
                disk_total_read_bps = pd.read_bps;
                disk_total_write_bps = pd.write_bps;
                disk_io_is_hardware = true;
            } else {
                physical_disks.push(pd);
            }
        }
        if !disk_io_is_hardware && !physical_disks.is_empty() {
            disk_total_read_bps = physical_disks.iter().map(|d| d.read_bps).sum();
            disk_total_write_bps = physical_disks.iter().map(|d| d.write_bps).sum();
            disk_io_is_hardware = true;
        }
        let live_disk_names: HashSet<String> =
            physical_disks.iter().map(|d| d.instance.clone()).collect();
        for pd in &physical_disks {
            let entry = disk_per_dev_log
                .entry(pd.instance.clone())
                .or_insert_with(|| {
                    [
                        LogTimeSeries::tmog_default(),
                        LogTimeSeries::tmog_default(),
                        LogTimeSeries::compact(),
                    ]
                });
            entry[0].push(now_ms, pd.read_bps.max(0.0) as f32);
            entry[1].push(now_ms, pd.write_bps.max(0.0) as f32);
            entry[2].push(now_ms, pd.active_pct.clamp(0.0, 100.0));
        }
        disk_per_dev_log.retain(|k, _| live_disk_names.contains(k));
        let disk_io_logs: HashMap<String, DiskIoLogs> = disk_per_dev_log
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    DiskIoLogs {
                        read_bps: v[0].snapshot(),
                        write_bps: v[1].snapshot(),
                        active_pct: v[2].snapshot(),
                    },
                )
            })
            .collect();

        disk_r_hist.push(disk_total_read_bps as f32);
        disk_w_hist.push(disk_total_write_bps as f32);
        disk_r_log.push(now_ms, disk_total_read_bps as f32);
        disk_w_log.push(now_ms, disk_total_write_bps as f32);
        app_history.maybe_autosave();

        // 7. Record Flight Recorder frame
        let mut by_cpu = processes.clone();
        by_cpu.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let top_proc_cpu: Vec<FlightProcessEntry> = by_cpu
            .iter()
            .take(12)
            .map(|p| FlightProcessEntry {
                pid: p.pid,
                name: p.name.clone(),
                cpu_pct: p.cpu_pct,
                memory_bytes: p.memory_bytes,
                net_tx_bps: p.net_tx_bps,
                net_rx_bps: p.net_rx_bps,
                disk_rw_bps: p.disk_read_bps + p.disk_write_bps,
                connections: p.active_connections,
            })
            .collect();

        let mut by_net = processes.clone();
        by_net.sort_by(|a, b| {
            (b.net_tx_bps + b.net_rx_bps)
                .partial_cmp(&(a.net_tx_bps + a.net_rx_bps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.active_connections.cmp(&a.active_connections))
        });
        let top_proc_net: Vec<FlightProcessEntry> = by_net
            .iter()
            .filter(|p| p.active_connections > 0 || p.net_tx_bps + p.net_rx_bps > 0.0)
            .take(12)
            .map(|p| FlightProcessEntry {
                pid: p.pid,
                name: p.name.clone(),
                cpu_pct: p.cpu_pct,
                memory_bytes: p.memory_bytes,
                net_tx_bps: p.net_tx_bps,
                net_rx_bps: p.net_rx_bps,
                disk_rw_bps: p.disk_read_bps + p.disk_write_bps,
                connections: p.active_connections,
            })
            .collect();

        let top_dest_flight: Vec<FlightDestinationEntry> = dest_summaries
            .iter()
            .take(10)
            .map(|d| FlightDestinationEntry {
                remote_ip: d.remote_ip.clone(),
                label: d.display_label.clone(),
                provider: d.provider.clone(),
                tx_bps: d.tx_rate_bps,
                rx_bps: d.rx_rate_bps,
                connections: d.active_connections,
                top_app: d.apps.first().cloned().unwrap_or_default(),
            })
            .collect();

        let top_gpu_pct = gpus
            .iter()
            .filter_map(|g| g.utilization_pct)
            .reduce(f32::max);
        let flight_gpus: Vec<FlightGpuEntry> = gpus
            .iter()
            .map(|g| FlightGpuEntry {
                index: g.index,
                name: g.name.clone(),
                vendor: g.vendor.clone(),
                utilization_pct: g.utilization_pct,
                engine_3d_pct: g.engine_3d_pct,
                engine_compute_pct: g.engine_compute_pct,
                engine_copy_pct: g.engine_copy_pct,
                engine_video_pct: g.engine_video_pct,
                vram_used_bytes: g.vram_used_bytes,
                vram_total_bytes: g.vram_total_bytes,
                temperature_c: g.temperature_c,
            })
            .collect();

        if let Some(recorded_frame) = flight_recorder.push(FlightFrame {
            seq: 0,
            timestamp_ms: now_ms,
            cpu_pct: cpu_global,
            per_core_pct: per_core_pct.clone(),
            ram_pct,
            ram_used_bytes: ram_used,
            top_gpu_pct,
            gpus: flight_gpus,
            net_rx_bps: net_total_rx_bps,
            net_tx_bps: net_total_tx_bps,
            disk_read_bps: disk_total_read_bps,
            disk_write_bps: disk_total_write_bps,
            active_connections: active_tcp_count + active_udp_count,
            process_count: processes.len(),
            active_rules: rules.iter().filter(|r| r.enabled && !r.is_expired()).count(),
            spikes: Vec::new(),
            gpu_spikes: Vec::new(),
            marker_note: None,
            top_processes_cpu: top_proc_cpu,
            top_processes_net: top_proc_net,
            top_destinations: top_dest_flight,
        }) {
            flight_archive.on_frame(&recorded_frame);
        }

        // Thermals (honest — never synthesize fake temperatures!)
        let thermals: Vec<ThermalSensor> = components
            .iter()
            .map(|c| ThermalSensor {
                label: c.label().to_string(),
                temp_c: c.temperature(),
                critical_c: c.critical(),
                source: "OS Hardware Sensor".to_string(),
            })
            .collect();

        let (hist_since, hist_entries) = app_history.snapshot();
        let (smart_loading, smart_list) = smart_shared
            .read()
            .map(|g| g.clone())
            .unwrap_or((false, Vec::new()));

        let (_, services_loaded, services_list) = services_shared
            .read()
            .map(|g| g.clone())
            .unwrap_or((false, false, Vec::new()));
        let (_, startup_loaded, startup_list) = startup_shared
            .read()
            .map(|g| g.clone())
            .unwrap_or((false, false, Vec::new()));
        let (_, installed_loaded, installed_list) = installed_shared
            .read()
            .map(|g| g.clone())
            .unwrap_or((false, false, Vec::new()));
        if let Some(af) = async_feedback.write().ok().and_then(|mut g| g.take()) {
            last_feedback = Some(af);
        }

        let fw_summary = firewall.summary();
        let mut hw = hardware.clone();
        hw.network_telemetry_mode = net_mon.mode_label();
        hw.firewall_backend = fw_summary.backend_name.clone();

        let snap = TelemetrySnapshot {
            tick,
            timestamp_ms: now_ms,
            refresh_interval_ms: cfg.refresh_interval_ms,
            uptime_secs: System::uptime(),
            elevated: crate::winmanifest::is_elevated(),
            net_mode_label: net_mon.mode_label(),
            etw_events: net_mon.etw_events_captured(),
            hardware: hw,
            cpu_topology: cpu_topology.clone(),
            core_kinds: core_kinds.clone(),
            parked_cores: cached_parked_cores.clone(),
            cpu_global_pct: cpu_global,
            cpu_kernel_pct,
            cpu_freq_mhz,
            per_core_pct,
            per_core_freq_mhz: per_core_freq,
            cpu_history: cpu_hist.as_vec(),
            cpu_log: cpu_log.snapshot(),
            cpu_kernel_log: cpu_kernel_log.snapshot(),
            per_core_history: per_core_hist.iter().map(RingSeries::as_vec).collect(),
            per_core_log: per_core_log.iter().map(LogTimeSeries::snapshot).collect(),
            sys_perf,
            ram_used_bytes: ram_used,
            ram_total_bytes: ram_total,
            ram_available_bytes: ram_avail,
            ram_pct,
            swap_used_bytes: sys.used_swap(),
            swap_total_bytes: sys.total_swap(),
            ram_history: ram_hist.as_vec(),
            ram_log: ram_log.snapshot(),
            gpus,
            gpu_util_history: gpu_hist.iter().map(RingSeries::as_vec).collect(),
            gpu_util_log: gpu_log.iter().map(LogTimeSeries::snapshot).collect(),
            gpu_engine_logs: gpu_eng_log
                .iter()
                .map(|a| GpuEngineLogs {
                    eng_3d: a[0].snapshot(),
                    eng_copy: a[1].snapshot(),
                    eng_video: a[2].snapshot(),
                    eng_compute: a[3].snapshot(),
                    vram_pct: a[4].snapshot(),
                    shared_vram_pct: a[5].snapshot(),
                })
                .collect(),
            nics,
            net_total_rx_bps,
            net_total_tx_bps,
            net_session_rx_bytes: net_session_rx,
            net_session_tx_bytes: net_session_tx,
            net_rx_history: net_rx_hist.as_vec(),
            net_tx_history: net_tx_hist.as_vec(),
            net_rx_log: net_rx_log.snapshot(),
            net_tx_log: net_tx_log.snapshot(),
            top_app_timelines,
            top_app_log,
            disks: disk_list,
            physical_disks,
            disk_io_logs,
            disk_io_is_hardware,
            disk_total_read_bps,
            disk_total_write_bps,
            disk_read_history: disk_r_hist.as_vec(),
            disk_write_history: disk_w_hist.as_vec(),
            disk_read_log: disk_r_log.snapshot(),
            disk_write_log: disk_w_log.snapshot(),
            power: platform::sample_power_status(),
            thermals,
            processes,
            affinity_rules: affinity_store.all().to_vec(),
            self_usage,
            connections,
            app_summaries,
            dest_summaries,
            active_tcp_count,
            active_udp_count,
            listening_count,
            established_count,
            inbound_count,
            outbound_count,
            total_connections_seen,
            rules: {
                let valid_ids: HashSet<u32> = rules.iter().map(|r| r.rule_id).collect();
                rule_hit_totals.retain(|id, _| valid_ids.contains(id));
                rules
            },
            rule_states: firewall.all_states(),
            rule_hits: {
                let mut hm: HashMap<u32, RuleHitStats> = HashMap::new();
                for (&id, &(total, last)) in &rule_hit_totals {
                    hm.insert(
                        id,
                        RuleHitStats {
                            active_matches: rule_active_counts.get(&id).copied().unwrap_or(0),
                            total_hits: total,
                            last_hit_ms: last,
                        },
                    );
                }
                for (&id, &active) in &rule_active_counts {
                    hm.entry(id).or_insert(RuleHitStats {
                        active_matches: active,
                        total_hits: active as u64,
                        last_hit_ms: Some(now_ms),
                    });
                }
                hm
            },
            firewall_summary: fw_summary,
            firewall_events: firewall.events(),
            sockets_killed: firewall.sockets_killed,
            dns_entries: if tick % 3 == 1 {
                dns_cache::snapshot_cache_entries()
            } else {
                shared_snap
                    .read()
                    .map(|s| s.dns_entries.clone())
                    .unwrap_or_default()
            },
            dns_observations: if tick % 3 == 1 {
                dns_cache::snapshot_observations()
            } else {
                shared_snap
                    .read()
                    .map(|s| s.dns_observations.clone())
                    .unwrap_or_default()
            },
            app_history_since_ms: hist_since,
            app_history: hist_entries,
            flight_frames: flight_recorder.snapshot_frames(),
            flight_recording: flight_recorder.recording,
            flight_capacity: flight_recorder.capacity(),
            flight_gpu_spike_threshold: flight_recorder.gpu_spike_threshold,
            flight_archive: flight_archive.status(),
            services: services_list,
            services_loaded,
            startup_apps: startup_list,
            startup_loaded,
            installed_apps: installed_list,
            installed_loaded,
            user_sessions: user_sessions_cache.clone(),
            drive_smart: smart_list,
            smart_loading,
            last_feedback: last_feedback.clone(),
        };

        if let Ok(mut w) = shared_snap.write() {
            *w = Arc::new(snap);
        }
    }
    flight_archive.flush_now();
    let _ = app_history.save();
}

#[allow(clippy::too_many_arguments)]
fn handle_command(
    cmd: HubCommand,
    cfg: &mut AppConfig,
    firewall: &mut FirewallManager,
    conn_state: &mut HashMap<String, PrevConnState>,
    rule_hit_totals: &mut HashMap<u32, (u64, Option<u64>)>,
    rule_hit_seen_conns: &mut HashSet<(u32, String)>,
    services_shared: &Arc<RwLock<(bool, bool, Vec<ServiceEntry>)>>,
    startup_shared: &Arc<RwLock<(bool, bool, Vec<StartupEntry>)>>,
    installed_shared: &Arc<RwLock<(bool, bool, Vec<InstalledApp>)>>,
    user_sessions_cache: &mut Vec<UserSession>,
    smart_shared: &Arc<RwLock<(bool, Vec<DriveSmartInfo>)>>,
    async_feedback: &Arc<RwLock<Option<(u64, bool, String)>>>,
    suspended_pids: &mut HashSet<u32>,
    last_pid_parents: &[(u32, Option<u32>)],
    app_history: &mut AppHistoryTracker,
    flight_recorder: &mut FlightRecorder,
    flight_archive: &mut FlightArchiveManager,
    affinity_store: &mut AffinityRuleStore,
    applied_affinity_ids: &mut HashSet<ProcessIdentity>,
) -> Option<(bool, String)> {
    match cmd {
        HubCommand::UpsertRule {
            rule,
            kill_existing,
        } => match firewall.upsert_rule(rule.clone(), kill_existing) {
            Ok(st) => Some((
                true,
                format!(
                    "Rule #{}: {} {} -> {} [{}]",
                    rule.rule_id,
                    rule.action,
                    rule.app_display(),
                    rule.target_summary(),
                    st.short_badge()
                ),
            )),
            Err(e) => Some((false, format!("Rule error: {e}"))),
        },
        HubCommand::DeleteRule(id) => {
            firewall.delete_rule(id);
            rule_hit_totals.remove(&id);
            rule_hit_seen_conns.retain(|(rid, _)| *rid != id);
            Some((true, format!("Deleted rule #{id}")))
        }
        HubCommand::ToggleRule {
            rule_id,
            kill_existing,
        } => {
            firewall.toggle_rule(rule_id, kill_existing);
            Some((true, format!("Toggled rule #{rule_id}")))
        }
        HubCommand::ExtendRule {
            rule_id,
            extra_seconds,
        } => {
            firewall.extend_rule(rule_id, extra_seconds);
            Some((true, format!("Extended rule #{rule_id} by +{extra_seconds}s")))
        }
        HubCommand::MakeRulePermanent(rule_id) => {
            firewall.make_rule_permanent(rule_id);
            Some((true, format!("Rule #{rule_id} is now PERMANENT")))
        }
        HubCommand::SwapRulePriority { id_a, id_b } => {
            if firewall.swap_rule_priority(id_a, id_b) {
                let ha = rule_hit_totals.remove(&id_a);
                let hb = rule_hit_totals.remove(&id_b);
                if let Some(v) = ha {
                    rule_hit_totals.insert(id_b, v);
                }
                if let Some(v) = hb {
                    rule_hit_totals.insert(id_a, v);
                }
                let updated: HashSet<(u32, String)> = rule_hit_seen_conns
                    .drain()
                    .map(|(rid, k)| {
                        let mapped = if rid == id_a {
                            id_b
                        } else if rid == id_b {
                            id_a
                        } else {
                            rid
                        };
                        (mapped, k)
                    })
                    .collect();
                *rule_hit_seen_conns = updated;
                Some((true, format!("Swapped priority: #{id_a} <-> #{id_b}")))
            } else {
                Some((false, format!("Could not swap #{id_a} and #{id_b}")))
            }
        }
        HubCommand::ImportRules {
            rules,
            replace,
            kill_existing,
        } => match firewall.import_rules(rules, replace, kill_existing) {
            Ok((added, dup, invalid)) => {
                if replace {
                    rule_hit_totals.clear();
                    rule_hit_seen_conns.clear();
                }
                Some((
                    true,
                    format!(
                        "Imported {added} rule(s) ({dup} duplicate(s), {invalid} invalid skipped)"
                    ),
                ))
            }
            Err(e) => Some((false, e)),
        },
        HubCommand::ResyncRules { kill_existing } => {
            firewall.resync_all(kill_existing);
            Some((true, "Re-synchronized all firewall rules with OS kernel".to_string()))
        }
        HubCommand::PurgeAllRules => match firewall.purge_all() {
            Ok(n) => {
                rule_hit_totals.clear();
                rule_hit_seen_conns.clear();
                Some((true, format!("Purged all rules & {n} OS firewall filters")))
            }
            Err(e) => Some((false, format!("Purge failed: {e}"))),
        },
        HubCommand::KillTcpConnection {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        } => match firewall.kill_tcp_connection(&local_ip, local_port, &remote_ip, remote_port) {
            Ok(()) => Some((true, format!("Killed TCP {remote_ip}:{remote_port}"))),
            Err(e) => Some((false, e)),
        },
        HubCommand::ClearClosedConnections => {
            let before = conn_state.len();
            conn_state.retain(|_, v| v.last_conn.active);
            Some((
                true,
                format!("Cleared {} closed connection(s)", before - conn_state.len()),
            ))
        }
        HubCommand::RefreshServices => {
            let busy = services_shared.read().map(|g| g.0).unwrap_or(false);
            if !busy {
                if let Ok(mut w) = services_shared.write() {
                    w.0 = true;
                }
                let ss = Arc::clone(services_shared);
                let _ = std::thread::Builder::new()
                    .name("rt-services".to_string())
                    .spawn(move || {
                        let list = platform::list_services();
                        if let Ok(mut w) = ss.write() {
                            w.0 = false;
                            w.1 = true;
                            w.2 = list;
                        }
                    });
            }
            None
        }
        HubCommand::ControlService { name, action } => {
            let ss = Arc::clone(services_shared);
            let fb = Arc::clone(async_feedback);
            let _ = std::thread::Builder::new()
                .name("rt-svc-ctrl".to_string())
                .spawn(move || {
                    let res = platform::control_service(&name, action);
                    let list = platform::list_services();
                    if let Ok(mut w) = ss.write() {
                        w.0 = false;
                        w.1 = true;
                        w.2 = list;
                    }
                    let msg = match res {
                        Ok(m) => (current_timestamp_ms(), true, m),
                        Err(e) => (current_timestamp_ms(), false, e),
                    };
                    if let Ok(mut w) = fb.write() {
                        *w = Some(msg);
                    }
                });
            None
        }
        HubCommand::RefreshStartup => {
            let busy = startup_shared.read().map(|g| g.0).unwrap_or(false);
            if !busy {
                if let Ok(mut w) = startup_shared.write() {
                    w.0 = true;
                }
                let ss = Arc::clone(startup_shared);
                let _ = std::thread::Builder::new()
                    .name("rt-startup".to_string())
                    .spawn(move || {
                        let list = platform::list_startup_apps();
                        if let Ok(mut w) = ss.write() {
                            w.0 = false;
                            w.1 = true;
                            w.2 = list;
                        }
                    });
            }
            None
        }
        HubCommand::ToggleStartup { entry, enable } => {
            let ss = Arc::clone(startup_shared);
            let fb = Arc::clone(async_feedback);
            let _ = std::thread::Builder::new()
                .name("rt-startup-tgl".to_string())
                .spawn(move || {
                    let res = platform::toggle_startup_app(&entry, enable);
                    let list = platform::list_startup_apps();
                    if let Ok(mut w) = ss.write() {
                        w.0 = false;
                        w.1 = true;
                        w.2 = list;
                    }
                    let msg = match res {
                        Ok(m) => (current_timestamp_ms(), true, m),
                        Err(e) => (current_timestamp_ms(), false, e),
                    };
                    if let Ok(mut w) = fb.write() {
                        *w = Some(msg);
                    }
                });
            None
        }
        HubCommand::RefreshInstalledApps => {
            let busy = installed_shared.read().map(|g| g.0).unwrap_or(false);
            if !busy {
                if let Ok(mut w) = installed_shared.write() {
                    w.0 = true;
                }
                let ss = Arc::clone(installed_shared);
                let _ = std::thread::Builder::new()
                    .name("rt-apps".to_string())
                    .spawn(move || {
                        let list = platform::list_installed_apps();
                        if let Ok(mut w) = ss.write() {
                            w.0 = false;
                            w.1 = true;
                            w.2 = list;
                        }
                    });
            }
            None
        }
        HubCommand::RefreshSmart => {
            let already = smart_shared.read().map(|g| g.0).unwrap_or(false);
            if !already {
                if let Ok(mut w) = smart_shared.write() {
                    w.0 = true;
                }
                let ss = Arc::clone(smart_shared);
                let _ = std::thread::Builder::new()
                    .name("rt-smart".to_string())
                    .spawn(move || {
                        let list = platform::list_drive_smart();
                        if let Ok(mut w) = ss.write() {
                            w.0 = false;
                            w.1 = list;
                        }
                    });
            }
            None
        }
        HubCommand::RefreshUsers => {
            *user_sessions_cache = platform::list_user_sessions();
            None
        }
        HubCommand::ResetAppHistory => {
            app_history.reset();
            Some((true, "App history cleared".to_string()))
        }
        HubCommand::SetFlightRecording(on) => {
            flight_recorder.recording = on;
            Some((
                true,
                if on {
                    "Flight Recorder resumed".to_string()
                } else {
                    "Flight Recorder paused".to_string()
                },
            ))
        }
        HubCommand::ClearFlightRecorder => {
            flight_recorder.clear();
            Some((true, "Flight Recorder buffer cleared".to_string()))
        }
        HubCommand::ImportFlightFrames(frames) => {
            let count = frames.len();
            flight_recorder.recording = false;
            flight_recorder.replace_frames(frames);
            Some((
                true,
                format!("Loaded {count} Flight Recorder frame(s) (paused for replay)"),
            ))
        }
        HubCommand::DropFlightMarker(note) => match flight_recorder.drop_marker(note) {
            Some((seq, label)) => {
                flight_archive.on_marker_dropped(seq, &label);
                Some((true, format!("Dropped Flight Recorder marker on frame #{seq}")))
            }
            None => Some((false, "No recorded frame available to bookmark yet.".to_string())),
        },
        HubCommand::SetFlightArchiveEnabled {
            enabled,
            max_days,
            max_mb,
        } => {
            cfg.flight_archive_enabled = enabled;
            cfg.flight_archive_max_days = max_days.clamp(1, 365);
            cfg.flight_archive_max_mb = max_mb.clamp(20, 4096);
            flight_archive.configure(
                cfg.flight_archive_enabled,
                cfg.flight_archive_max_days,
                cfg.flight_archive_max_mb,
            );
            Some((
                true,
                if enabled {
                    format!(
                        "Flight Recorder archive enabled ({})",
                        flight_archive.root().display()
                    )
                } else {
                    "Flight Recorder archive paused (existing archives kept)".to_string()
                },
            ))
        }
        HubCommand::SaveFlightArchiveNow => {
            let frames = flight_recorder.snapshot_frames();
            match flight_archive.save_snapshot_frames(&frames) {
                Ok(summary) => Some((
                    true,
                    format!(
                        "Archived {} frame(s) ({} spikes) → {}",
                        summary.frame_count, summary.spike_count, summary.file_name
                    ),
                )),
                Err(e) => Some((false, format!("Archive snapshot failed: {e}"))),
            }
        }
        HubCommand::DeleteFlightArchiveSession(file_name) => {
            match FlightArchiveManager::delete_session(flight_archive.root(), &file_name) {
                Ok(()) => {
                    flight_archive.refresh_cached_stats();
                    Some((true, format!("Deleted archived session {file_name}")))
                }
                Err(e) => Some((false, format!("Delete failed: {e}"))),
            }
        }
        HubCommand::UpdateConfig {
            refresh_ms,
            reverse_dns,
            flight_seconds,
            cpu_spike_threshold,
            gpu_spike_threshold,
            flight_archive_enabled,
            flight_archive_max_days,
            flight_archive_max_mb,
        } => {
            cfg.refresh_interval_ms = refresh_ms;
            cfg.reverse_dns_enabled = reverse_dns;
            cfg.flight_recorder_seconds = flight_seconds;
            let safe_thresh = if cpu_spike_threshold.is_finite() {
                cpu_spike_threshold.clamp(20.0, 99.0)
            } else {
                80.0
            };
            let safe_gpu_thresh = if gpu_spike_threshold.is_finite() {
                gpu_spike_threshold.clamp(20.0, 99.0)
            } else {
                90.0
            };
            cfg.cpu_spike_threshold = safe_thresh;
            cfg.gpu_spike_threshold = safe_gpu_thresh;
            cfg.flight_archive_enabled = flight_archive_enabled;
            cfg.flight_archive_max_days = flight_archive_max_days.clamp(1, 365);
            cfg.flight_archive_max_mb = flight_archive_max_mb.clamp(20, 4096);
            flight_recorder.set_capacity(flight_seconds);
            flight_recorder.cpu_spike_threshold = safe_thresh;
            flight_recorder.gpu_spike_threshold = safe_gpu_thresh;
            flight_archive.configure(
                cfg.flight_archive_enabled,
                cfg.flight_archive_max_days,
                cfg.flight_archive_max_mb,
            );
            None
        }
        HubCommand::ProcessTerminate { pid, force } => match platform::terminate_process(pid, force) {
            Ok(()) => {
                suspended_pids.remove(&pid);
                Some((true, format!("Terminated PID {pid}")))
            }
            Err(e) => Some((false, e)),
        },
        HubCommand::ProcessTerminateTree { pid } => {
            let self_pid = std::process::id();
            if pid == 0 || pid == 4 || pid == self_pid {
                return Some((false, "Refusing to terminate System or RustyTrace itself".to_string()));
            }
            // Collect descendants bottom-up (children terminated before parents)
            let mut order = Vec::new();
            let mut visited = HashSet::new();
            fn collect_desc(
                cur: u32,
                edges: &[(u32, Option<u32>)],
                visited: &mut HashSet<u32>,
                out: &mut Vec<u32>,
            ) {
                if !visited.insert(cur) {
                    return;
                }
                for &(child, ppid) in edges {
                    if ppid == Some(cur) && child != cur {
                        collect_desc(child, edges, visited, out);
                    }
                }
                out.push(cur);
            }
            collect_desc(pid, last_pid_parents, &mut visited, &mut order);
            let mut killed = 0usize;
            let mut first_err: Option<String> = None;
            for target in order {
                if target == 0 || target == 4 || target == self_pid {
                    continue;
                }
                match platform::terminate_process(target, true) {
                    Ok(()) => {
                        suspended_pids.remove(&target);
                        killed += 1;
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if killed > 0 && first_err.is_none() {
                Some((true, format!("Terminated process tree for PID {pid} ({killed} proc)")))
            } else if killed > 0 {
                Some((
                    true,
                    format!(
                        "Terminated {killed} proc(s) in tree for PID {pid} (partial: {})",
                        first_err.unwrap_or_default()
                    ),
                ))
            } else {
                Some((
                    false,
                    first_err.unwrap_or_else(|| format!("Failed to terminate tree for PID {pid}")),
                ))
            }
        }
        HubCommand::ProcessSuspend { pid, suspend } => {
            match platform::set_process_suspended(pid, suspend) {
                Ok(()) => {
                    if suspend {
                        suspended_pids.insert(pid);
                    } else {
                        suspended_pids.remove(&pid);
                    }
                    Some((
                        true,
                        format!("{} PID {pid}", if suspend { "Suspended" } else { "Resumed" }),
                    ))
                }
                Err(e) => Some((false, e)),
            }
        }
        HubCommand::ProcessSetPriority { pid, priority } => {
            match platform::set_process_priority(pid, priority) {
                Ok(()) => Some((true, format!("Set PID {pid} priority -> {}", priority.label()))),
                Err(e) => Some((false, e)),
            }
        }
        HubCommand::ProcessSetAffinity { pid, mask } => {
            match platform::set_process_affinity(pid, mask) {
                Ok(()) => Some((true, format!("Set PID {pid} CPU affinity -> 0x{mask:X}"))),
                Err(e) => Some((false, e)),
            }
        }
        HubCommand::SaveAffinityRule {
            display_name,
            preset,
        } => {
            if preset.is_default() {
                match affinity_store.remove(&display_name) {
                    Ok(true) => Some((
                        true,
                        format!("Removed saved affinity rule for '{display_name}'"),
                    )),
                    Ok(false) => None,
                    Err(e) => Some((false, e)),
                }
            } else {
                match affinity_store.upsert(&display_name, preset) {
                    Ok(rule) => {
                        applied_affinity_ids.clear();
                        Some((
                            true,
                            format!(
                                "Saved auto-apply affinity rule for '{}'",
                                rule.display_name
                            ),
                        ))
                    }
                    Err(e) => Some((false, e)),
                }
            }
        }
        HubCommand::DeleteAffinityRule { process_name } => {
            match affinity_store.remove(&process_name) {
                Ok(true) => Some((
                    true,
                    format!("Removed saved affinity rule for '{process_name}'"),
                )),
                Ok(false) => Some((
                    true,
                    format!("No saved affinity rule existed for '{process_name}'"),
                )),
                Err(e) => Some((false, e)),
            }
        }
        HubCommand::ProcessSetEfficiency { pid, enabled } => {
            match platform::set_process_efficiency_mode(pid, enabled) {
                Ok(()) => Some((
                    true,
                    format!(
                        "{} Efficiency Mode (EcoQoS) for PID {pid}",
                        if enabled { "Enabled" } else { "Disabled" }
                    ),
                )),
                Err(e) => Some((false, e)),
            }
        }
        HubCommand::ClearDnsCache => {
            dns_cache::clear_cache();
            Some((true, "DNS name cache cleared".to_string()))
        }
    }
}
