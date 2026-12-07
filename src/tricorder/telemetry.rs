//! Non-blocking 30 FPS hardware telemetry engine for the System Tricorder tab.
//!
//! Architecture matches System Tricorder v2.7.7–v2.7.9:
//! - Lock-protected latest-value slot (a slow UI frame skips older frames instead of replaying backlog).
//! - Slow/driver-backed sensors (ADLX, NVML, Energy Meter, GPU adapter memory, physical disk I/O)
//!   run in dedicated `_SensorPoller` threads with `max_age` stale-data expiry so a stalling GPU
//!   driver ages one metric instead of freezing the entire UI.
//! - Adaptive polling cadence: 30 FPS (~33 ms) when Tricorder is visible, low-overhead 2 Hz idle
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

impl CpuTopology {
    /// Vendor-accurate sibling thread label (`"SMT"` on AMD, `"HT"` on Intel/other).
    pub fn smt_label(&self) -> &'static str {
        if self.is_amd {
            "SMT"
        } else {
            "HT"
        }
    }

    /// Bitmask of all logical CPUs representable in a 64-bit group-0 affinity mask.
    pub fn all_logical_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grp in &self.p_logical {
            for &id in grp {
                if id < 64 {
                    mask |= 1u64 << id;
                }
            }
        }
        for &id in &self.e_logical {
            if id < 64 {
                mask |= 1u64 << id;
            }
        }
        if mask == 0 {
            let n = self.logical_cores.clamp(1, 64);
            if n >= 64 {
                u64::MAX
            } else {
                (1u64 << n) - 1
            }
        } else {
            mask
        }
    }

    /// Bitmask containing exactly one primary logical thread per **real physical core**
    /// (excludes all HT/SMT sibling threads while preserving every physical P-core and E-core).
    pub fn physical_primary_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grp in &self.p_logical {
            if let Some(&primary) = grp.first() {
                if primary < 64 {
                    mask |= 1u64 << primary;
                }
            }
        }
        for &id in &self.e_logical {
            if id < 64 {
                mask |= 1u64 << id;
            }
        }
        if mask == 0 {
            self.all_logical_mask()
        } else {
            mask
        }
    }

    /// Bitmask of HT/SMT secondary sibling threads (`group[1..]`). Zero on non-SMT CPUs.
    pub fn smt_sibling_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grp in &self.p_logical {
            for &sib in grp.iter().skip(1) {
                if sib < 64 {
                    mask |= 1u64 << sib;
                }
            }
        }
        mask
    }

    /// Return `true` when `cpu_idx` is a secondary HT/SMT sibling thread.
    pub fn is_smt_sibling(&self, cpu_idx: usize) -> bool {
        cpu_idx < 64 && (self.smt_sibling_mask() & (1u64 << cpu_idx)) != 0
    }

    /// Bitmask of all logical threads belonging to P-cores (or all cores if non-hybrid).
    pub fn p_core_all_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grp in &self.p_logical {
            for &id in grp {
                if id < 64 {
                    mask |= 1u64 << id;
                }
            }
        }
        mask
    }

    /// Bitmask of primary physical threads belonging to P-cores (excludes HT siblings).
    pub fn p_core_physical_mask(&self) -> u64 {
        let mut mask = 0u64;
        for grp in &self.p_logical {
            if let Some(&primary) = grp.first() {
                if primary < 64 {
                    mask |= 1u64 << primary;
                }
            }
        }
        mask
    }

    /// Bitmask of all E-core logical CPUs (`0` on non-hybrid CPUs).
    pub fn e_core_mask(&self) -> u64 {
        let mut mask = 0u64;
        for &id in &self.e_logical {
            if id < 64 {
                mask |= 1u64 << id;
            }
        }
        mask
    }

    /// True if at least one core in group 0 (`cpu < 64`) exposes an HT/SMT sibling thread.
    pub fn has_smt_in_group0(&self) -> bool {
        self.smt_sibling_mask() != 0
    }

    /// Remove all HT/SMT sibling bits from `mask`.
    ///
    /// If a physical core only had a sibling bit selected (and not its primary bit), that core is
    /// promoted to its primary logical CPU (when allowed by `sys_mask`) so stripping SMT preserves
    /// the user's selected physical cores and avoids collapsing to `0`.
    pub fn strip_smt_siblings(&self, mask: u64, sys_mask: u64) -> u64 {
        let sibs = self.smt_sibling_mask();
        let mut out = mask & !sibs & sys_mask;
        for grp in &self.p_logical {
            let Some(&primary) = grp.first() else {
                continue;
            };
            if primary >= 64 {
                continue;
            }
            let p_bit = 1u64 << primary;
            let had_any = grp
                .iter()
                .any(|&id| id < 64 && (mask & (1u64 << id)) != 0);
            if had_any && (out & p_bit) == 0 && (sys_mask & p_bit) != 0 {
                out |= p_bit;
            }
        }
        if out == 0 {
            let phys = self.physical_primary_mask() & sys_mask;
            if phys != 0 {
                phys
            } else {
                mask & sys_mask
            }
        } else {
            out
        }
    }

    /// Count how many distinct physical cores (`cpu < 64`) have at least one bit set in `mask`.
    pub fn count_selected_physical_cores(&self, mask: u64) -> usize {
        let p_sel = self
            .p_logical
            .iter()
            .filter(|grp| grp.iter().any(|&id| id < 64 && (mask & (1u64 << id)) != 0))
            .count();
        let e_sel = self
            .e_logical
            .iter()
            .filter(|&&id| id < 64 && (mask & (1u64 << id)) != 0)
            .count();
        if self.p_logical.is_empty() && self.e_logical.is_empty() {
            mask.count_ones() as usize
        } else {
            p_sel + e_sel
        }
    }

    /// Return physical core groups `(kind, ordinal_in_kind, logical_ids_lt_64)` sorted cleanly.
    pub fn physical_core_groups(&self) -> Vec<(crate::platform::CoreKind, usize, Vec<usize>)> {
        use crate::platform::CoreKind;
        let mut out = Vec::with_capacity(self.p_logical.len() + self.e_logical.len());
        let p_kind = if self.is_hybrid {
            CoreKind::Performance
        } else {
            CoreKind::Standard
        };
        for (ord, grp) in self.p_logical.iter().enumerate() {
            let ids: Vec<usize> = grp.iter().copied().filter(|&id| id < 64).collect();
            if !ids.is_empty() {
                out.push((p_kind, ord, ids));
            }
        }
        for (ord, &id) in self.e_logical.iter().enumerate() {
            if id < 64 {
                out.push((CoreKind::Efficiency, ord, vec![id]));
            }
        }
        if out.is_empty() {
            let n = self.logical_cores.clamp(1, 64);
            for i in 0..n {
                out.push((CoreKind::Standard, i, vec![i]));
            }
        }
        out
    }

    /// Human-readable short description of an affinity mask relative to `sys_mask`.
    pub fn describe_affinity_mask(&self, mask: u64, sys_mask: u64) -> String {
        let eff_sys = if sys_mask != 0 {
            sys_mask
        } else {
            self.all_logical_mask()
        };
        let eff = mask & eff_sys;
        let sel = eff.count_ones();
        let tot = eff_sys.count_ones();
        let smt = self.smt_label();
        if eff == eff_sys {
            return format!("All ({sel}/{tot})");
        }
        let has_smt = (self.smt_sibling_mask() & eff_sys) != 0;
        let phys_all = self.physical_primary_mask() & eff_sys;
        if has_smt && eff == phys_all && phys_all != 0 {
            return format!("Physical · No {smt} ({sel}/{tot})");
        }
        if self.is_hybrid {
            let p_all = self.p_core_all_mask() & eff_sys;
            let p_phys = self.p_core_physical_mask() & eff_sys;
            let e_all = self.e_core_mask() & eff_sys;
            if has_smt && eff == p_phys && p_phys != 0 && p_phys != p_all {
                return format!("P-Cores · No {smt} ({sel}/{tot})");
            }
            if eff == p_all && p_all != 0 {
                return format!("P-Cores ({sel}/{tot})");
            }
            if eff == e_all && e_all != 0 {
                return format!("E-Cores ({sel}/{tot})");
            }
        }
        if has_smt && (eff & self.smt_sibling_mask()) == 0 {
            return format!("Custom · No {smt} ({sel}/{tot})");
        }
        format!("Custom ({sel}/{tot})")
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

        let sensor_name = name.to_string();
        let handle = thread::Builder::new()
            .name(format!("tc-{sensor_name}"))
            .spawn(move || {
                #[cfg(windows)]
                backend::raise_current_thread_priority();

                let mut state = init();
                let mut last_slow_warn: Option<Instant> = None;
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
                    let elapsed = started.elapsed();
                    if elapsed >= Duration::from_millis(500)
                        && last_slow_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
                    {
                        last_slow_warn = Some(Instant::now());
                        tracing::warn!(
                            "[Tricorder] Slow {} sensor call: {:.3} s (dashboard unaffected)",
                            sensor_name,
                            elapsed.as_secs_f64()
                        );
                    }
                    let wait = interval.saturating_sub(elapsed);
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

/// Return `true` when the CPU brand string identifies an AMD processor
/// (guarded against false hybrid P/E classification from varying scheduler scores on Zen CPUs).
pub fn is_amd_brand(cpu_brand: &str) -> bool {
    cpu_brand.to_ascii_lowercase().contains("amd") || cpu_brand.contains("AuthenticAMD")
}

/// Parse a Linux sysfs CPU list such as `"0-1,10-13,22-23"` into sorted unique logical CPU IDs.
pub fn parse_sysfs_cpu_list(raw: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in raw.trim().split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((a_s, b_s)) = tok.split_once('-') {
            if let (Ok(a), Ok(b)) = (a_s.trim().parse::<usize>(), b_s.trim().parse::<usize>()) {
                // Guard against malformed huge ranges in synthetic/corrupt input
                if a <= b && b - a <= 4096 {
                    out.extend(a..=b);
                }
            }
        } else if let Ok(v) = tok.parse::<usize>() {
            out.push(v);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Build a normalized, deterministically ordered `CpuTopology` from per-physical-core
/// `(efficiency_class, logical_cpu_ids)` records.
///
/// - Higher `efficiency_class` denotes Performance (P) cores; all lower classes (including both
///   E-cores and LP-E-cores on 3-tier Meteor Lake / Arrow Lake-H designs) are grouped as E-cores.
/// - Homogeneous AMD CPUs are never flagged as hybrid even if the OS exposes varying scheduler
///   scores, while preserving true SMT sibling pairs (`group.len() >= 2`).
/// - Non-HT hybrid CPUs (e.g. Intel Arrow Lake Core Ultra 200S) yield `is_hybrid = true` and
///   `has_ht = false` with 1-element solo groups inside `p_logical`.
pub fn build_cpu_topology(
    is_amd: bool,
    num_sockets: usize,
    raw_cores: Vec<(u8, Vec<usize>)>,
    fallback_logical: usize,
) -> CpuTopology {
    let num_sockets = num_sockets.max(1);
    let mut cores: Vec<(u8, Vec<usize>)> = raw_cores
        .into_iter()
        .filter_map(|(eff, mut g)| {
            g.sort_unstable();
            g.dedup();
            (!g.is_empty()).then_some((eff, g))
        })
        .collect();

    if cores.is_empty() {
        let logical = fallback_logical.max(1);
        return CpuTopology {
            is_hybrid: false,
            is_amd,
            has_ht: false,
            num_sockets,
            physical_cores: logical,
            logical_cores: logical,
            p_cores: logical,
            p_threads: logical,
            e_cores: 0,
            e_threads: 0,
            p_logical: (0..logical).map(|i| vec![i]).collect(),
            e_logical: Vec::new(),
        };
    }

    // Order physical cores deterministically by their lowest logical CPU index.
    cores.sort_by_key(|(_, g)| g[0]);

    let physical_cores = cores.len();
    let logical_cores: usize = cores.iter().map(|(_, g)| g.len()).sum();
    let min_eff = cores.iter().map(|(e, _)| *e).min().unwrap_or(0);
    let max_eff = cores.iter().map(|(e, _)| *e).max().unwrap_or(0);

    if !is_amd && max_eff > min_eff {
        let p_logical: Vec<Vec<usize>> = cores
            .iter()
            .filter(|(e, _)| *e == max_eff)
            .map(|(_, g)| g.clone())
            .collect();
        let e_groups: Vec<&Vec<usize>> = cores
            .iter()
            .filter(|(e, _)| *e < max_eff)
            .map(|(_, g)| g)
            .collect();
        let e_logical: Vec<usize> = e_groups.iter().flat_map(|g| g.iter().copied()).collect();
        let p_threads: usize = p_logical.iter().map(Vec::len).sum();
        let has_ht = p_logical.iter().any(|g| g.len() > 1)
            || e_groups.iter().any(|g| g.len() > 1);
        CpuTopology {
            is_hybrid: true,
            is_amd,
            has_ht,
            num_sockets,
            physical_cores,
            logical_cores,
            p_cores: p_logical.len(),
            p_threads,
            e_cores: e_groups.len(),
            e_threads: e_logical.len(),
            p_logical,
            e_logical,
        }
    } else {
        let p_logical: Vec<Vec<usize>> = cores.into_iter().map(|(_, g)| g).collect();
        let has_ht = p_logical.iter().any(|g| g.len() > 1);
        CpuTopology {
            is_hybrid: false,
            is_amd,
            has_ht,
            num_sockets,
            physical_cores,
            logical_cores,
            p_cores: physical_cores,
            p_threads: logical_cores,
            e_cores: 0,
            e_threads: 0,
            p_logical,
            e_logical: Vec::new(),
        }
    }
}

/// Detect the live host's CPU thread topology (physical cores, HT/SMT sibling groups, P/E split).
pub fn detect_host_cpu_topology(cpu_brand: &str) -> CpuTopology {
    backend::detect_cpu_topology(cpu_brand)
}

/// Compute human-friendly CPU hint text (`"24C / 24T  ·  8P + 16E"` or `"24C / 32T  ·  8P (HT) + 16E"`).
pub fn format_cpu_hint(topo: &CpuTopology) -> String {
    let sock_txt = if topo.num_sockets > 1 {
        format!("  ·  {}× Socket", topo.num_sockets)
    } else {
        String::new()
    };
    let mut hint = format!("{}C / {}T{sock_txt}", topo.physical_cores, topo.logical_cores);
    if topo.is_hybrid {
        if topo.has_ht {
            hint.push_str(&format!("  ·  {}P (HT) + {}E", topo.p_cores, topo.e_cores));
        } else {
            hint.push_str(&format!("  ·  {}P + {}E", topo.p_cores, topo.e_cores));
        }
    } else if topo.has_ht {
        hint.push_str(if topo.is_amd {
            "  ·  SMT"
        } else {
            "  ·  HT"
        });
    }
    hint
}
