//! Non-blocking 30 FPS hardware telemetry engine for the System Tricorder tab.
//!
//! Architecture matches System Tricorder v2.7.7–v2.7.9:
//! - Lock-protected latest-value slot (a slow UI frame skips older frames instead of replaying backlog).
//! - Slow/driver-backed sensors (ADLX, NVML, Energy Meter, GPU adapter memory, physical disk I/O)
//!   run in dedicated `_SensorPoller` threads with `max_age` stale-data expiry so a stalling GPU
//!   driver ages one metric instead of freezing the entire UI.
//! - Adaptive polling cadence: 30 FPS (~33 ms) when Tricorder is visible, low-overhead 1 Hz idle
//!   keepalive when viewing another RustyTrace tab, paused while hidden in the system tray.

use chrono::{DateTime, Local};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(windows)]
#[path = "telemetry_win.rs"]
pub(crate) mod backend;

#[cfg(not(windows))]
#[path = "telemetry_unix.rs"]
pub(crate) mod backend;

/// Known discrete Intel Arc model substrings (fallback when DXGI VRAM is unavailable).
pub const ARC_DMODEL: &[&str] = &[
    "a310", "a350", "a370", "a380", "a530", "a550", "a570", "a580", "a730", "a750", "a770",
    "b570", "b580", "b770", "pro a40", "pro a50", "pro a60", "pro b50", "pro b60",
];

/// AMD integrated GPU PCI Device IDs (Ryzen APUs / RDNA2+ iGPUs).
pub const AMD_IGPU_DEV_IDS: &[&str] = &[
    "15d8", "15d9", "164e", "164f", "1681", "1682", // RDNA2/3 iGPUs
    "1636", "1637", "1638", "1639", "163c", "163d", // older APU iGPUs
];

/// Known software / virtual display adapter name substrings to exclude.
pub const VIRTUAL_GPU_NAMES: &[&str] = &[
    "microsoft basic",
    "remote desktop",
    "parsec",
    "virtual",
    "citrix",
    "vmware",
    "indirect",
];

/// True CPU thread topology used by `ResponsiveCoreGrid`.
#[derive(Debug, Clone)]
pub struct CpuTopology {
    pub is_hybrid: bool,
    pub is_amd: bool,
    pub has_ht: bool,
    pub num_sockets: usize,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub p_cores: usize,
    pub p_threads: usize,
    pub e_cores: usize,
    pub e_threads: usize,
    /// Per-physical-core logical CPU indices (2 elements when HT/SMT sibling present).
    pub p_logical: Vec<Vec<usize>>,
    /// Flat list of logical CPU indices for E-cores (never have HT).
    pub e_logical: Vec<usize>,
}

impl Default for CpuTopology {
    fn default() -> Self {
        Self {
            is_hybrid: false,
            is_amd: false,
            has_ht: false,
            num_sockets: 1,
            physical_cores: 1,
            logical_cores: 1,
            p_cores: 1,
            p_threads: 1,
            e_cores: 0,
            e_threads: 0,
            p_logical: vec![vec![0]],
            e_logical: Vec::new(),
        }
    }
}

/// Static detected discrete GPU descriptor (shared between tile builder & monitor loop).
#[derive(Debug, Clone)]
pub struct DetectedGpu {
    pub name: String,
    pub vram_total_gb: f64,
    /// PCI device id (`"0x1E02"`), PCI slot (Linux), or `"nvml:<index>"` (TCC NVIDIA).
    pub dev_key: String,
    pub vendor: String,
    pub card_dir: String,
}

/// Static detected physical drive descriptor (`key` matches `drive_<key>` tile IDs).
#[derive(Debug, Clone)]
pub struct DriveInfo {
    /// e.g. `"PhysicalDrive0"` on Windows, `"nvme0n1"` on Linux, `"all"` fallback.
    pub key: String,
    /// Compact display label, e.g. `"C:"`, `"C:/D:"`, `"C: Ubuntu"`.
    pub label: String,
}

/// One-shot hardware inventory captured at startup.
#[derive(Debug, Clone)]
pub struct TricorderHardware {
    pub cpu_brand: String,
    pub topology: CpuTopology,
    pub ram_type: String,
    pub dgpus: Vec<DetectedGpu>,
    pub has_igpu: bool,
    pub igpu_card_dir: String,
    pub igpu_pci_slot: String,
    pub drives: Vec<DriveInfo>,
    pub supports_cpu_power_tile: bool,
}

impl Default for TricorderHardware {
    fn default() -> Self {
        Self {
            cpu_brand: "CPU".to_string(),
            topology: CpuTopology::default(),
            ram_type: "RAM".to_string(),
            dgpus: Vec::new(),
            has_igpu: false,
            igpu_card_dir: String::new(),
            igpu_pci_slot: String::new(),
            drives: vec![DriveInfo {
                key: "all".to_string(),
                label: "All Drives".to_string(),
            }],
            supports_cpu_power_tile: cfg!(any(windows, target_os = "linux")),
        }
    }
}

/// Per-GPU instantaneous telemetry sample.
#[derive(Debug, Clone, Default)]
pub struct GpuSample {
    pub name: String,
    pub luid: String,
    pub gpu_total_percent: f32,
    pub gpu_3d_percent: f32,
    pub gpu_compute_percent: f32,
    pub gpu_copy0_percent: f32,
    pub gpu_copy1_percent: f32,
    pub gpu_codec_percent: f32,
    pub gpu_vram_used_gb: f32,
    pub gpu_vram_total_gb: f32,
    pub gpu_power_watts: Option<f32>,
    /// Label describing which driver source supplied overall load/power (e.g. `"ADLX"`, `"NVML"`, `"WDDM"`).
    pub source_note: String,
}

/// Per-drive instantaneous I/O rate sample (MB/s).
#[derive(Debug, Clone, Default)]
pub struct DriveSample {
    pub key: String,
    pub label: String,
    pub read_mbps: f32,
    pub write_mbps: f32,
}

/// Complete instantaneous hardware frame published at 30 FPS.
#[derive(Debug, Clone)]
pub struct TricorderSample {
    pub seq: u64,
    pub cpu_total_percent: f32,
    pub cpu_cores: HashMap<usize, f32>,
    pub cpu_power_watts: Option<f32>,
    pub ram_total_gb: f32,
    pub ram_used_gb: f32,
    pub ram_percent: f32,
    pub gpus: Vec<GpuSample>,
    pub igpu_percent: f32,
    pub disk_read_mbps: f32,
    pub disk_write_mbps: f32,
    pub drives: Vec<DriveSample>,
    pub timestamp: DateTime<Local>,
    pub adlx_active: bool,
    pub nvml_active: bool,
}

/// Dedicated background sensor poller thread with stale-data expiry (mirrors `_SensorPoller`).
#[allow(dead_code)]
pub(crate) struct SensorPoller<T: Clone + Send + 'static> {
    slot: Arc<Mutex<Option<(Instant, T)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[allow(dead_code)]
impl<T: Clone + Send + 'static> SensorPoller<T> {
    pub fn spawn<S, FInit, FPoll, FDrop>(
        name: &str,
        interval: Duration,
        paused: Arc<AtomicBool>,
        init: FInit,
        mut poll: FPoll,
        teardown: FDrop,
    ) -> Self
    where
        FInit: FnOnce() -> S + Send + 'static,
        FPoll: FnMut(&mut S) -> Option<T> + Send + 'static,
        FDrop: FnOnce(S) + Send + 'static,
    {
        let slot: Arc<Mutex<Option<(Instant, T)>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let slot_bg = Arc::clone(&slot);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name(format!("tc-{name}"))
            .spawn(move || {
                #[cfg(windows)]
                backend::raise_current_thread_priority();

                let mut state = init();
                while !stop_bg.load(Ordering::Relaxed) {
                    if paused.load(Ordering::Relaxed) {
                        sleep_interruptible(&stop_bg, Duration::from_millis(120));
                        continue;
                    }
                    let started = Instant::now();
                    if let Some(value) = poll(&mut state) {
                        if let Ok(mut guard) = slot_bg.lock() {
                            *guard = Some((Instant::now(), value));
                        }
                    }
                    let wait = interval.saturating_sub(started.elapsed());
                    if !wait.is_zero() {
                        sleep_interruptible(&stop_bg, wait);
                    }
                }
                teardown(state);
            })
            .ok();

        Self { slot, stop, handle }
    }

    /// Return the cached value if it is younger than `max_age`.
    pub fn latest(&self, max_age: Duration) -> Option<T> {
        let guard = self.slot.lock().ok()?;
        let (ts, val) = guard.as_ref()?;
        if ts.elapsed() <= max_age {
            Some(val.clone())
        } else {
            None
        }
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    pub fn join_timeout(&mut self, timeout: Duration) -> bool {
        let Some(handle) = self.handle.take() else {
            return true;
        };
        let deadline = Instant::now() + timeout;
        while !handle.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if handle.is_finished() {
            let _ = handle.join();
            true
        } else {
            false
        }
    }
}

pub(crate) fn sleep_interruptible(stop: &AtomicBool, dur: Duration) {
    let deadline = Instant::now() + dur;
    while !stop.load(Ordering::Relaxed) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        thread::sleep(rem.min(Duration::from_millis(25)));
    }
}

/// Handle owned by the Tricorder UI view to read hardware inventory and 30 FPS samples.
pub struct TricorderEngine {
    hardware: Arc<TricorderHardware>,
    latest: Arc<Mutex<Option<TricorderSample>>>,
    stop: Arc<AtomicBool>,
    fast_mode: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TricorderEngine {
    /// Detect hardware (one-shot) and launch the dedicated non-blocking monitor thread.
    pub fn start() -> Self {
        let hardware = Arc::new(backend::analyze_hardware());
        let latest = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let fast_mode = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));

        let hw_bg = Arc::clone(&hardware);
        let latest_bg = Arc::clone(&latest);
        let stop_bg = Arc::clone(&stop);
        let fast_bg = Arc::clone(&fast_mode);
        let paused_bg = Arc::clone(&paused);

        let handle = thread::Builder::new()
            .name("rt-tricorder-mon".to_string())
            .spawn(move || {
                backend::run_monitor_loop(hw_bg, latest_bg, stop_bg, fast_bg, paused_bg);
            })
            .ok();

        Self {
            hardware,
            latest,
            stop,
            fast_mode,
            paused,
            handle,
        }
    }

    pub fn hardware(&self) -> &TricorderHardware {
        &self.hardware
    }

    /// Enable 30 FPS polling while the Tricorder tab is visible; false falls back to ~1 Hz.
    pub fn set_fast_mode(&self, fast: bool) {
        self.fast_mode.store(fast, Ordering::Relaxed);
    }

    /// Pause sensor polling completely (e.g. while hidden in the system tray).
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    /// Take the newest published frame (clearing the slot so duplicate frames are never pushed).
    pub fn take_latest(&self) -> Option<TricorderSample> {
        self.latest.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for TricorderEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

/// Shared publish helper writing into the latest-value slot.
pub(crate) fn publish_sample(slot: &Arc<Mutex<Option<TricorderSample>>>, sample: TricorderSample) {
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(sample);
    }
}

/// Compute human-friendly CPU hint text (`"24C / 24T  ·  8P + 16E"`).
pub fn format_cpu_hint(topo: &CpuTopology) -> String {
    let sock_txt = if topo.num_sockets > 1 {
        format!("  ·  {}× Socket", topo.num_sockets)
    } else {
        String::new()
    };
    let mut hint = format!("{}C / {}T{sock_txt}", topo.physical_cores, topo.logical_cores);
    if topo.is_hybrid {
        hint.push_str(&format!("  ·  {}P + {}E", topo.p_cores, topo.e_cores));
    } else if topo.has_ht {
        hint.push_str(if topo.is_amd {
            "  ·  SMT"
        } else {
            "  ·  HT"
        });
    }
    hint
}
