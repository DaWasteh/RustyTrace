//! TMOG Pro-inspired Flight Recorder: continuous timestamped telemetry ring buffer
//! with automatic CPU/RAM/Net/Disk and per-GPU spike detection, pause/rewind/step-through,
//! JSON export/import, and an optional cross-platform local Documents archive.
use crate::tricorder::config::short_gpu_name;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const ARCHIVE_FORMAT_VERSION: u32 = 2;
const ARCHIVE_INDEX_VERSION: u32 = 1;
const ARCHIVE_ROTATE_FRAMES: usize = 1800; // ~30 min @ 1 Hz
const ARCHIVE_CHECKPOINT_FRAMES: usize = 60; // ~1 min @ 1 Hz
const ARCHIVE_SPIKE_FLUSH_MIN_MS: u64 = 10_000;
const GPU_VRAM_SPIKE_THRESHOLD_PCT: f32 = 92.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpikeKind {
    CpuSpike,
    MemoryHigh,
    NetworkBurst,
    ConnectionBurst,
    DiskBurst,
    GpuSpike,
}

impl SpikeKind {
    pub fn label(self) -> &'static str {
        match self {
            SpikeKind::CpuSpike => "CPU Spike",
            SpikeKind::MemoryHigh => "High RAM",
            SpikeKind::NetworkBurst => "Net Burst",
            SpikeKind::ConnectionBurst => "Conn Burst",
            SpikeKind::DiskBurst => "Disk Burst",
            SpikeKind::GpuSpike => "GPU Spike",
        }
    }
}

/// Specific reason a per-GPU spike was flagged on a Flight Recorder frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum GpuSpikeReason {
    /// GPU overall utilization met or exceeded the configured GPU spike threshold.
    #[default]
    LoadHigh,
    /// GPU dedicated VRAM utilization met or exceeded 92%.
    VramHigh,
    /// Sudden per-GPU utilization surge (>= 60% and >= +45 percentage points over rolling EMA).
    LoadBurst,
}

impl GpuSpikeReason {
    pub fn label(self) -> &'static str {
        match self {
            GpuSpikeReason::LoadHigh => "Load",
            GpuSpikeReason::VramHigh => "VRAM",
            GpuSpikeReason::LoadBurst => "Burst",
        }
    }
}

/// Per-GPU anomaly event detected on a single `FlightFrame`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuSpikeEvent {
    pub gpu_index: usize,
    pub gpu_name: String,
    pub utilization_pct: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vram_pct: Option<f32>,
    #[serde(default)]
    pub kind: GpuSpikeReason,
}

impl GpuSpikeEvent {
    pub fn badge_label(&self) -> String {
        match self.kind {
            GpuSpikeReason::LoadHigh => {
                format!("GPU {} {:.0}%", self.gpu_index, self.utilization_pct)
            }
            GpuSpikeReason::VramHigh => format!(
                "GPU {} VRAM {:.0}%",
                self.gpu_index,
                self.vram_pct.unwrap_or(0.0)
            ),
            GpuSpikeReason::LoadBurst => {
                format!("GPU {} Burst {:.0}%", self.gpu_index, self.utilization_pct)
            }
        }
    }
}

/// Per-GPU telemetry captured on each Flight Recorder frame (multi-GPU first-class).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightGpuEntry {
    pub index: usize,
    pub name: String,
    #[serde(default)]
    pub vendor: String,
    pub utilization_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_3d_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_compute_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_copy_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_video_pct: Option<f32>,
    #[serde(default)]
    pub vram_used_bytes: u64,
    #[serde(default)]
    pub vram_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f32>,
}

impl FlightGpuEntry {
    pub fn vram_pct(&self) -> Option<f32> {
        if self.vram_total_bytes == 0 {
            return None;
        }
        let pct = (self.vram_used_bytes as f64 / self.vram_total_bytes as f64 * 100.0) as f32;
        Some(if pct.is_finite() {
            pct.clamp(0.0, 100.0)
        } else {
            0.0
        })
    }

    pub fn short_name(&self) -> String {
        short_gpu_name(&self.name)
    }
}

/// Aggregated per-GPU statistics & spike counts across a sequence of `FlightFrame`s.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightGpuPeakSummary {
    pub gpu_index: usize,
    pub gpu_name: String,
    #[serde(default)]
    pub vendor: String,
    pub peak_util_pct: f32,
    #[serde(default)]
    pub avg_util_pct: f32,
    #[serde(default)]
    pub peak_vram_pct: Option<f32>,
    #[serde(default)]
    pub peak_temp_c: Option<f32>,
    pub spike_count: usize,
    #[serde(default)]
    pub load_spike_count: usize,
    #[serde(default)]
    pub vram_spike_count: usize,
    #[serde(default)]
    pub peak_frame_idx: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightProcessEntry {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
    pub net_tx_bps: f64,
    pub net_rx_bps: f64,
    pub disk_rw_bps: f64,
    pub connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightDestinationEntry {
    pub remote_ip: String,
    pub label: String,
    pub provider: String,
    pub tx_bps: f64,
    pub rx_bps: f64,
    pub connections: usize,
    pub top_app: String,
}

/// One tick recorded inside the Flight Recorder ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightFrame {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub cpu_pct: f32,
    pub per_core_pct: Vec<f32>,
    pub ram_pct: f32,
    pub ram_used_bytes: u64,
    pub top_gpu_pct: Option<f32>,
    /// Per-GPU metrics captured on this tick (empty in legacy v1 recordings).
    #[serde(default)]
    pub gpus: Vec<FlightGpuEntry>,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub active_connections: usize,
    pub process_count: usize,
    pub active_rules: usize,
    pub spikes: Vec<SpikeKind>,
    /// Per-GPU spikes flagged on this tick (load, burst, and/or VRAM).
    #[serde(default)]
    pub gpu_spikes: Vec<GpuSpikeEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_note: Option<String>,
    pub top_processes_cpu: Vec<FlightProcessEntry>,
    pub top_processes_net: Vec<FlightProcessEntry>,
    pub top_destinations: Vec<FlightDestinationEntry>,
}

impl FlightFrame {
    pub fn has_any_event(&self) -> bool {
        !self.spikes.is_empty() || !self.gpu_spikes.is_empty() || self.marker_note.is_some()
    }

    pub fn gpu_by_index(&self, gpu_index: usize) -> Option<&FlightGpuEntry> {
        self.gpus.iter().find(|g| g.index == gpu_index)
    }

    pub fn has_gpu_spike(&self, gpu_index: usize) -> bool {
        self.gpu_spikes.iter().any(|s| s.gpu_index == gpu_index)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecordingFile {
    pub format_version: u32,
    pub exported_at: String,
    pub hostname: String,
    pub frames: Vec<FlightFrame>,
}

/// Compute per-GPU peaks, averages, and spike counts across a recording.
pub fn compute_gpu_summaries(frames: &[FlightFrame]) -> Vec<FlightGpuPeakSummary> {
    struct Acc {
        name: String,
        vendor: String,
        peak_util: f32,
        sum_util: f64,
        util_samples: u64,
        peak_vram: Option<f32>,
        peak_temp: Option<f32>,
        spike_frames: usize,
        load_spikes: usize,
        vram_spikes: usize,
        peak_frame_idx: usize,
    }

    let mut map: BTreeMap<usize, Acc> = BTreeMap::new();
    for (idx, frame) in frames.iter().enumerate() {
        for g in &frame.gpus {
            let acc = map.entry(g.index).or_insert_with(|| Acc {
                name: g.name.clone(),
                vendor: g.vendor.clone(),
                peak_util: 0.0,
                sum_util: 0.0,
                util_samples: 0,
                peak_vram: None,
                peak_temp: None,
                spike_frames: 0,
                load_spikes: 0,
                vram_spikes: 0,
                peak_frame_idx: idx,
            });
            if acc.name.is_empty() && !g.name.is_empty() {
                acc.name = g.name.clone();
            }
            if acc.vendor.is_empty() && !g.vendor.is_empty() {
                acc.vendor = g.vendor.clone();
            }
            if let Some(u) = g.utilization_pct.filter(|v| v.is_finite()) {
                let clamped = u.clamp(0.0, 100.0);
                if clamped > acc.peak_util || acc.util_samples == 0 {
                    acc.peak_util = clamped;
                    acc.peak_frame_idx = idx;
                }
                acc.sum_util += clamped as f64;
                acc.util_samples += 1;
            }
            if let Some(vp) = g.vram_pct() {
                acc.peak_vram = Some(acc.peak_vram.map_or(vp, |cur| cur.max(vp)));
            }
            if let Some(tc) = g.temperature_c.filter(|v| v.is_finite()) {
                acc.peak_temp = Some(acc.peak_temp.map_or(tc, |cur| cur.max(tc)));
            }
        }
        // Count per-GPU spike frames & breakdown
        let mut frame_flagged: HashSet<usize> = HashSet::new();
        for sp in &frame.gpu_spikes {
            let acc = map.entry(sp.gpu_index).or_insert_with(|| Acc {
                name: sp.gpu_name.clone(),
                vendor: String::new(),
                peak_util: sp.utilization_pct,
                sum_util: 0.0,
                util_samples: 0,
                peak_vram: sp.vram_pct,
                peak_temp: None,
                spike_frames: 0,
                load_spikes: 0,
                vram_spikes: 0,
                peak_frame_idx: idx,
            });
            if frame_flagged.insert(sp.gpu_index) {
                acc.spike_frames += 1;
            }
            match sp.kind {
                GpuSpikeReason::LoadHigh | GpuSpikeReason::LoadBurst => acc.load_spikes += 1,
                GpuSpikeReason::VramHigh => acc.vram_spikes += 1,
            }
        }
    }

    // Legacy fallback: recordings from format v1 only stored `top_gpu_pct`
    if map.is_empty() && frames.iter().any(|f| f.top_gpu_pct.is_some()) {
        let mut peak = 0.0_f32;
        let mut sum = 0.0_f64;
        let mut cnt = 0u64;
        let mut peak_idx = 0usize;
        let mut spikes = 0usize;
        for (idx, f) in frames.iter().enumerate() {
            if let Some(u) = f.top_gpu_pct.filter(|v| v.is_finite()) {
                let c = u.clamp(0.0, 100.0);
                if c > peak || cnt == 0 {
                    peak = c;
                    peak_idx = idx;
                }
                sum += c as f64;
                cnt += 1;
            }
            if f.spikes.contains(&SpikeKind::GpuSpike) {
                spikes += 1;
            }
        }
        return vec![FlightGpuPeakSummary {
            gpu_index: 0,
            gpu_name: "GPU 0 (legacy)".to_string(),
            vendor: String::new(),
            peak_util_pct: peak,
            avg_util_pct: if cnt > 0 { (sum / cnt as f64) as f32 } else { 0.0 },
            peak_vram_pct: None,
            peak_temp_c: None,
            spike_count: spikes,
            load_spike_count: spikes,
            vram_spike_count: 0,
            peak_frame_idx: peak_idx,
        }];
    }

    map.into_iter()
        .map(|(gpu_index, acc)| FlightGpuPeakSummary {
            gpu_index,
            gpu_name: if acc.name.is_empty() {
                format!("GPU {gpu_index}")
            } else {
                acc.name
            },
            vendor: acc.vendor,
            peak_util_pct: acc.peak_util,
            avg_util_pct: if acc.util_samples > 0 {
                (acc.sum_util / acc.util_samples as f64) as f32
            } else {
                0.0
            },
            peak_vram_pct: acc.peak_vram,
            peak_temp_c: acc.peak_temp,
            spike_count: acc.spike_frames,
            load_spike_count: acc.load_spikes,
            vram_spike_count: acc.vram_spikes,
            peak_frame_idx: acc.peak_frame_idx,
        })
        .collect()
}

/// Thread-owned ring buffer of `FlightFrame`s.
pub struct FlightRecorder {
    capacity: usize,
    frames: VecDeque<FlightFrame>,
    next_seq: u64,
    pub recording: bool,
    pub cpu_spike_threshold: f32,
    pub gpu_spike_threshold: f32,
    rolling_net_bps: f64,
    rolling_disk_bps: f64,
    rolling_gpu_pct: HashMap<usize, f32>,
    prev_conn_count: usize,
}

impl FlightRecorder {
    pub fn new(capacity: usize, cpu_spike_threshold: f32) -> Self {
        Self::with_thresholds(capacity, cpu_spike_threshold, 90.0)
    }

    pub fn with_thresholds(
        capacity: usize,
        cpu_spike_threshold: f32,
        gpu_spike_threshold: f32,
    ) -> Self {
        let cap = capacity.clamp(60, 7200);
        Self {
            capacity: cap,
            frames: VecDeque::with_capacity(cap.min(1024)),
            next_seq: 1,
            recording: true,
            cpu_spike_threshold: if cpu_spike_threshold.is_finite() {
                cpu_spike_threshold.clamp(20.0, 99.0)
            } else {
                80.0
            },
            gpu_spike_threshold: if gpu_spike_threshold.is_finite() {
                gpu_spike_threshold.clamp(20.0, 99.0)
            } else {
                90.0
            },
            rolling_net_bps: 0.0,
            rolling_disk_bps: 0.0,
            rolling_gpu_pct: HashMap::new(),
            prev_conn_count: 0,
        }
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.clamp(60, 7200);
        while self.frames.len() > self.capacity {
            self.frames.pop_front();
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        self.rolling_net_bps = 0.0;
        self.rolling_disk_bps = 0.0;
        self.rolling_gpu_pct.clear();
        self.prev_conn_count = 0;
    }

    /// Tag the most recently recorded frame with a manual user bookmark label.
    pub fn drop_marker(&mut self, note: String) -> Option<(u64, String)> {
        let clean = note.trim();
        let label = if clean.is_empty() {
            "Bookmark".to_string()
        } else {
            clean.chars().take(80).collect()
        };
        let last = self.frames.back_mut()?;
        last.marker_note = Some(label.clone());
        Some((last.seq, label))
    }

    /// Append a new frame and run automatic CPU/RAM/Net/Disk and per-GPU spike checks.
    /// Returns the finalized frame when recording is active.
    pub fn push(&mut self, mut frame: FlightFrame) -> Option<FlightFrame> {
        if !self.recording {
            return None;
        }
        frame.seq = self.next_seq;
        self.next_seq += 1;

        let mut spikes = Vec::new();
        if frame.cpu_pct.is_finite() && frame.cpu_pct >= self.cpu_spike_threshold {
            spikes.push(SpikeKind::CpuSpike);
        }
        if frame.ram_pct.is_finite() && frame.ram_pct >= 90.0 {
            spikes.push(SpikeKind::MemoryHigh);
        }
        let rx = if frame.net_rx_bps.is_finite() && frame.net_rx_bps >= 0.0 {
            frame.net_rx_bps
        } else {
            0.0
        };
        let tx = if frame.net_tx_bps.is_finite() && frame.net_tx_bps >= 0.0 {
            frame.net_tx_bps
        } else {
            0.0
        };
        let total_net = rx + tx;
        if self.frames.len() >= 5
            && total_net > 512.0 * 1024.0
            && total_net > self.rolling_net_bps * 3.5
        {
            spikes.push(SpikeKind::NetworkBurst);
        }
        if self.prev_conn_count > 0 && frame.active_connections >= self.prev_conn_count + 20 {
            spikes.push(SpikeKind::ConnectionBurst);
        }
        let dr = if frame.disk_read_bps.is_finite() && frame.disk_read_bps >= 0.0 {
            frame.disk_read_bps
        } else {
            0.0
        };
        let dw = if frame.disk_write_bps.is_finite() && frame.disk_write_bps >= 0.0 {
            frame.disk_write_bps
        } else {
            0.0
        };
        let total_disk = dr + dw;
        if self.frames.len() >= 5
            && total_disk > 50.0 * 1024.0 * 1024.0
            && total_disk > self.rolling_disk_bps * 3.5
        {
            spikes.push(SpikeKind::DiskBurst);
        }

        // Per-GPU spike checks (LoadHigh, LoadBurst, VramHigh) across EVERY GPU!
        let mut gpu_spikes = Vec::new();
        let warm = self.frames.len() >= 5;
        if !frame.gpus.is_empty() {
            // Keep `top_gpu_pct` synced with the max across all GPUs on this frame
            let max_gpu = frame
                .gpus
                .iter()
                .filter_map(|g| g.utilization_pct.filter(|v| v.is_finite()))
                .reduce(f32::max);
            if max_gpu.is_some() {
                frame.top_gpu_pct = max_gpu;
            }
            for g in &frame.gpus {
                let vram_pct = g.vram_pct();
                let short = g.short_name();
                if let Some(u_raw) = g.utilization_pct.filter(|v| v.is_finite()) {
                    let u = u_raw.clamp(0.0, 100.0);
                    let prev_ema = self.rolling_gpu_pct.get(&g.index).copied();
                    if u >= self.gpu_spike_threshold {
                        gpu_spikes.push(GpuSpikeEvent {
                            gpu_index: g.index,
                            gpu_name: short.clone(),
                            utilization_pct: u,
                            vram_pct,
                            kind: GpuSpikeReason::LoadHigh,
                        });
                    } else if warm && u >= 60.0 && prev_ema.is_some_and(|ema| u >= ema + 45.0) {
                        gpu_spikes.push(GpuSpikeEvent {
                            gpu_index: g.index,
                            gpu_name: short.clone(),
                            utilization_pct: u,
                            vram_pct,
                            kind: GpuSpikeReason::LoadBurst,
                        });
                    }
                    let next_ema = match prev_ema {
                        Some(old) if old.is_finite() => old * 0.85 + u * 0.15,
                        _ => u,
                    };
                    self.rolling_gpu_pct.insert(g.index, next_ema);
                }
                if let Some(vp) = vram_pct {
                    if vp >= GPU_VRAM_SPIKE_THRESHOLD_PCT {
                        gpu_spikes.push(GpuSpikeEvent {
                            gpu_index: g.index,
                            gpu_name: short,
                            utilization_pct: g
                                .utilization_pct
                                .filter(|v| v.is_finite())
                                .unwrap_or(0.0)
                                .clamp(0.0, 100.0),
                            vram_pct: Some(vp),
                            kind: GpuSpikeReason::VramHigh,
                        });
                    }
                }
            }
            if !gpu_spikes.is_empty() {
                spikes.push(SpikeKind::GpuSpike);
            }
        } else if frame
            .top_gpu_pct
            .is_some_and(|g| g.is_finite() && g >= self.gpu_spike_threshold)
        {
            spikes.push(SpikeKind::GpuSpike);
        }

        frame.spikes = spikes;
        frame.gpu_spikes = gpu_spikes;

        self.rolling_net_bps = if !self.rolling_net_bps.is_finite() || self.rolling_net_bps == 0.0 {
            total_net
        } else {
            self.rolling_net_bps * 0.85 + total_net * 0.15
        };
        self.rolling_disk_bps =
            if !self.rolling_disk_bps.is_finite() || self.rolling_disk_bps == 0.0 {
                total_disk
            } else {
                self.rolling_disk_bps * 0.85 + total_disk * 0.15
            };
        self.prev_conn_count = frame.active_connections;

        if self.frames.len() >= self.capacity {
            self.frames.pop_front();
        }
        let cloned = frame.clone();
        self.frames.push_back(frame);
        Some(cloned)
    }

    pub fn snapshot_frames(&self) -> Vec<FlightFrame> {
        self.frames.iter().cloned().collect()
    }

    pub fn replace_frames(&mut self, frames: Vec<FlightFrame>) {
        self.frames.clear();
        for f in frames {
            if self.frames.len() >= self.capacity {
                self.frames.pop_front();
            }
            self.next_seq = self.next_seq.max(f.seq.saturating_add(1));
            self.frames.push_back(f);
        }
    }

    pub fn export_to_file(
        frames: &[FlightFrame],
        path: &Path,
        hostname: &str,
    ) -> std::io::Result<()> {
        let payload = FlightRecordingFile {
            format_version: ARCHIVE_FORMAT_VERSION,
            exported_at: chrono::Utc::now().to_rfc3339(),
            hostname: hostname.to_string(),
            frames: frames.to_vec(),
        };
        write_json_atomic(path, &payload)
    }

    pub fn import_from_file(path: &Path) -> std::io::Result<FlightRecordingFile> {
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }
}

// ── Optional Local Documents Archive (Windows / Linux / macOS) ──────────────

/// Resolve the OS-native Documents folder archive directory:
/// - Windows: `%USERPROFILE%\Documents\RustyTrace\FlightRecorderArchive` (or Known Folder Documents)
/// - Linux:   `$XDG_DOCUMENTS_DIR/RustyTrace/FlightRecorderArchive` or `~/Documents/...`
/// - macOS:   `~/Documents/RustyTrace/FlightRecorderArchive`
pub fn default_archive_dir() -> PathBuf {
    let base = dirs::document_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Documents")))
        .unwrap_or_else(crate::config::AppConfig::config_dir);
    base.join("RustyTrace").join("FlightRecorderArchive")
}

/// Metadata summary for a single archived Flight Recorder session file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightArchiveSessionSummary {
    pub file_name: String,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub hostname: String,
    pub frame_count: usize,
    pub file_size_bytes: u64,
    pub spike_count: usize,
    pub marker_count: usize,
    pub peak_cpu_pct: f32,
    pub peak_ram_pct: f32,
    #[serde(default)]
    pub gpu_peaks: Vec<FlightGpuPeakSummary>,
}

/// Persistent cross-session spike & bookmark debugging event stored in `spike_events.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightSpikeLogEntry {
    pub timestamp_ms: u64,
    pub session_file: String,
    pub frame_seq: u64,
    pub cpu_pct: f32,
    pub ram_pct: f32,
    #[serde(default)]
    pub net_rx_bps: f64,
    #[serde(default)]
    pub net_tx_bps: f64,
    #[serde(default)]
    pub disk_read_bps: f64,
    #[serde(default)]
    pub disk_write_bps: f64,
    #[serde(default)]
    pub spikes: Vec<SpikeKind>,
    #[serde(default)]
    pub gpu_spikes: Vec<GpuSpikeEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_cpu_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_net_process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FlightArchiveIndex {
    format_version: u32,
    sessions: Vec<FlightArchiveSessionSummary>,
}

/// Lightweight status published inside `TelemetrySnapshot` (zero disk I/O on UI thread).
#[derive(Debug, Clone)]
pub struct FlightArchiveStatus {
    pub enabled: bool,
    pub archive_dir: PathBuf,
    pub active_session_file: Option<String>,
    pub session_count: usize,
    pub total_bytes: u64,
    pub total_spike_events: usize,
    pub max_days: u32,
    pub max_mb: u32,
    pub last_saved_ms: Option<u64>,
    pub last_error: Option<String>,
}

impl Default for FlightArchiveStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            archive_dir: default_archive_dir(),
            active_session_file: None,
            session_count: 0,
            total_bytes: 0,
            total_spike_events: 0,
            max_days: 14,
            max_mb: 250,
            last_saved_ms: None,
            last_error: None,
        }
    }
}

/// Background-owned manager for local Flight Recorder session & spike archives.
pub struct FlightArchiveManager {
    root: PathBuf,
    enabled: bool,
    max_days: u32,
    max_mb: u32,
    hostname: String,
    active_file_name: Option<String>,
    active_date_tag: String,
    session_frames: Vec<FlightFrame>,
    frames_since_flush: usize,
    dirty_spike: bool,
    last_saved_ms: Option<u64>,
    last_error: Option<String>,
    cached_session_count: usize,
    cached_total_bytes: u64,
    cached_spike_events: usize,
}

impl FlightArchiveManager {
    pub fn new(
        root: PathBuf,
        enabled: bool,
        max_days: u32,
        max_mb: u32,
        hostname: String,
    ) -> Self {
        let mut mgr = Self {
            root,
            enabled,
            max_days: max_days.clamp(1, 365),
            max_mb: max_mb.clamp(20, 4096),
            hostname,
            active_file_name: None,
            active_date_tag: String::new(),
            session_frames: Vec::new(),
            frames_since_flush: 0,
            dirty_spike: false,
            last_saved_ms: None,
            last_error: None,
            cached_session_count: 0,
            cached_total_bytes: 0,
            cached_spike_events: 0,
        };
        if mgr.root.is_dir() {
            mgr.refresh_cached_stats();
            if mgr.enabled {
                mgr.prune_retention();
            }
        }
        mgr
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn configure(&mut self, enabled: bool, max_days: u32, max_mb: u32) {
        let was_enabled = self.enabled;
        self.enabled = enabled;
        self.max_days = max_days.clamp(1, 365);
        self.max_mb = max_mb.clamp(20, 4096);
        if was_enabled && !enabled {
            self.flush_now();
            self.session_frames.clear();
            self.active_file_name = None;
            self.frames_since_flush = 0;
            self.dirty_spike = false;
        } else if enabled {
            if let Err(e) = fs::create_dir_all(Self::sessions_dir(&self.root)) {
                self.last_error = Some(format!("Archive folder error: {e}"));
            } else {
                self.last_error = None;
                self.prune_retention();
                self.refresh_cached_stats();
            }
        }
    }

    pub fn status(&self) -> FlightArchiveStatus {
        FlightArchiveStatus {
            enabled: self.enabled,
            archive_dir: self.root.clone(),
            active_session_file: self.active_file_name.clone(),
            session_count: self.cached_session_count,
            total_bytes: self.cached_total_bytes,
            total_spike_events: self.cached_spike_events,
            max_days: self.max_days,
            max_mb: self.max_mb,
            last_saved_ms: self.last_saved_ms,
            last_error: self.last_error.clone(),
        }
    }

    fn sessions_dir(root: &Path) -> PathBuf {
        root.join("sessions")
    }

    fn index_path(root: &Path) -> PathBuf {
        root.join("index.json")
    }

    fn spike_log_path(root: &Path) -> PathBuf {
        root.join("spike_events.jsonl")
    }

    fn sanitize_host_slug(host: &str) -> String {
        let slug: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(24)
            .collect();
        if slug.is_empty() {
            "host".to_string()
        } else {
            slug
        }
    }

    fn current_date_tag() -> String {
        chrono::Local::now().format("%Y%m%d").to_string()
    }

    fn ensure_active_session(&mut self) {
        let today = Self::current_date_tag();
        let need_rotate = self.active_file_name.is_none()
            || self.session_frames.len() >= ARCHIVE_ROTATE_FRAMES
            || (!self.active_date_tag.is_empty() && self.active_date_tag != today);
        if need_rotate {
            if !self.session_frames.is_empty() {
                self.flush_now();
            }
            self.session_frames.clear();
            self.frames_since_flush = 0;
            self.dirty_spike = false;
            self.active_date_tag = today;
            let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
            let host = Self::sanitize_host_slug(&self.hostname);
            let mut candidate = format!("flight_{ts}_{host}.rtflight.json");
            let sdir = Self::sessions_dir(&self.root);
            if sdir.join(&candidate).exists() {
                let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
                candidate = format!("flight_{ts}_{host}_{suffix}.rtflight.json");
            }
            self.active_file_name = Some(candidate);
        }
    }

    /// Record a live `FlightFrame` into the active local archive session (if enabled).
    pub fn on_frame(&mut self, frame: &FlightFrame) {
        if !self.enabled {
            return;
        }
        self.ensure_active_session();
        self.session_frames.push(frame.clone());
        self.frames_since_flush += 1;

        if frame.has_any_event() {
            if let Some(ref fname) = self.active_file_name.clone() {
                let entry = build_spike_log_entry(frame, fname);
                if let Err(e) = Self::append_spike_entry(&self.root, &entry) {
                    self.last_error = Some(format!("Spike log write failed: {e}"));
                } else {
                    self.cached_spike_events = self.cached_spike_events.saturating_add(1);
                    self.dirty_spike = true;
                }
            }
        }

        let due_periodic = self.frames_since_flush >= ARCHIVE_CHECKPOINT_FRAMES;
        let due_spike = self.dirty_spike
            && self
                .last_saved_ms
                .is_none_or(|last| frame.timestamp_ms.saturating_sub(last) >= ARCHIVE_SPIKE_FLUSH_MIN_MS);
        let due_rotate = self.session_frames.len() >= ARCHIVE_ROTATE_FRAMES;

        if due_periodic || due_spike || due_rotate {
            self.flush_now();
        }
    }

    /// Record a manual bookmark placed onto the newest frame.
    pub fn on_marker_dropped(&mut self, seq: u64, note: &str) {
        if !self.enabled {
            return;
        }
        if let Some(frame) = self.session_frames.iter_mut().rev().find(|f| f.seq == seq) {
            frame.marker_note = Some(note.to_string());
            let frame_copy = frame.clone();
            if let Some(ref fname) = self.active_file_name.clone() {
                let entry = build_spike_log_entry(&frame_copy, fname);
                if Self::append_spike_entry(&self.root, &entry).is_ok() {
                    self.cached_spike_events = self.cached_spike_events.saturating_add(1);
                }
            }
            self.dirty_spike = true;
            self.flush_now();
        }
    }

    /// Atomically flush the currently buffered session frames to disk and update `index.json`.
    pub fn flush_now(&mut self) {
        if self.session_frames.is_empty() {
            return;
        }
        let Some(fname) = self.active_file_name.clone() else {
            return;
        };
        let path = Self::sessions_dir(&self.root).join(&fname);
        match FlightRecorder::export_to_file(&self.session_frames, &path, &self.hostname) {
            Ok(()) => {
                let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let summary = summarize_session(&fname, &self.hostname, &self.session_frames, size);
                self.upsert_index_summary(summary);
                self.frames_since_flush = 0;
                self.dirty_spike = false;
                self.last_saved_ms = Some(crate::types::current_timestamp_ms());
                self.last_error = None;
                self.prune_retention();
                self.refresh_cached_stats();
            }
            Err(e) => {
                self.last_error = Some(format!("Archive flush failed: {e}"));
                tracing::warn!("[FlightArchive] flush failed: {e}");
            }
        }
    }

    /// Save an arbitrary frame slice (e.g., the current in-memory ring buffer) as a standalone
    /// archived session right now — works even when automatic continuous archiving is off.
    pub fn save_snapshot_frames(
        &mut self,
        frames: &[FlightFrame],
    ) -> std::io::Result<FlightArchiveSessionSummary> {
        if frames.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "No frames to archive",
            ));
        }
        let sdir = Self::sessions_dir(&self.root);
        fs::create_dir_all(&sdir)?;
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let host = Self::sanitize_host_slug(&self.hostname);
        let mut fname = format!("flight_snap_{ts}_{host}.rtflight.json");
        if sdir.join(&fname).exists() {
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
            fname = format!("flight_snap_{ts}_{host}_{suffix}.rtflight.json");
        }
        let path = sdir.join(&fname);
        FlightRecorder::export_to_file(frames, &path, &self.hostname)?;
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let summary = summarize_session(&fname, &self.hostname, frames, size);
        self.upsert_index_summary(summary.clone());

        // Also record any spikes/markers from this snapshot into `spike_events.jsonl`
        for f in frames {
            if f.has_any_event() {
                let entry = build_spike_log_entry(f, &fname);
                let _ = Self::append_spike_entry(&self.root, &entry);
            }
        }
        self.last_saved_ms = Some(crate::types::current_timestamp_ms());
        self.last_error = None;
        self.prune_retention();
        self.refresh_cached_stats();
        Ok(summary)
    }

    fn append_spike_entry(root: &Path, entry: &FlightSpikeLogEntry) -> std::io::Result<()> {
        fs::create_dir_all(root)?;
        let line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(Self::spike_log_path(root))?;
        writeln!(f, "{line}")
    }

    fn upsert_index_summary(&self, summary: FlightArchiveSessionSummary) {
        let mut sessions = Self::list_sessions(&self.root);
        if let Some(existing) = sessions.iter_mut().find(|s| s.file_name == summary.file_name) {
            *existing = summary;
        } else {
            sessions.push(summary);
        }
        sessions.sort_by_key(|s| std::cmp::Reverse(s.ended_ms));
        let idx = FlightArchiveIndex {
            format_version: ARCHIVE_INDEX_VERSION,
            sessions,
        };
        let _ = write_json_atomic(&Self::index_path(&self.root), &idx);
    }

    /// Enforce age (`max_days`) and disk-cap (`max_mb`) retention rules while never deleting
    /// the currently active recording session.
    pub fn prune_retention(&mut self) {
        let mut sessions = Self::list_sessions(&self.root);
        if sessions.is_empty() {
            return;
        }
        let now_ms = crate::types::current_timestamp_ms();
        let max_age_ms = (self.max_days as u64).saturating_mul(86_400_000);
        let max_bytes = (self.max_mb as u64).saturating_mul(1024 * 1024);
        let sdir = Self::sessions_dir(&self.root);
        let active = self.active_file_name.as_deref();
        let mut pruned_any = false;

        // 1. Prune sessions older than `max_days`
        sessions.retain(|s| {
            if active == Some(s.file_name.as_str()) {
                return true;
            }
            let too_old = now_ms.saturating_sub(s.ended_ms) > max_age_ms;
            if too_old {
                let _ = fs::remove_file(sdir.join(&s.file_name));
                pruned_any = true;
                false
            } else {
                true
            }
        });

        // 2. Prune oldest sessions until total footprint <= `max_bytes`
        sessions.sort_by_key(|s| std::cmp::Reverse(s.ended_ms)); // newest first
        let mut total: u64 = sessions.iter().map(|s| s.file_size_bytes).sum();
        while total > max_bytes && sessions.len() > 1 {
            if let Some(pos) = sessions
                .iter()
                .rposition(|s| active != Some(s.file_name.as_str()))
            {
                let removed = sessions.remove(pos);
                total = total.saturating_sub(removed.file_size_bytes);
                let _ = fs::remove_file(sdir.join(&removed.file_name));
                pruned_any = true;
            } else {
                break;
            }
        }

        if pruned_any {
            let idx = FlightArchiveIndex {
                format_version: ARCHIVE_INDEX_VERSION,
                sessions: sessions.clone(),
            };
            let _ = write_json_atomic(&Self::index_path(&self.root), &idx);
            let valid_files: HashSet<&str> = sessions.iter().map(|s| s.file_name.as_str()).collect();
            Self::compact_spike_log(&self.root, &valid_files, now_ms.saturating_sub(max_age_ms));
        }
    }

    fn compact_spike_log(root: &Path, valid_files: &HashSet<&str>, min_ts_ms: u64) {
        let path = Self::spike_log_path(root);
        let Ok(raw) = fs::read_to_string(&path) else {
            return;
        };
        let mut kept = String::new();
        for line in raw.lines() {
            if let Ok(entry) = serde_json::from_str::<FlightSpikeLogEntry>(line) {
                if entry.timestamp_ms >= min_ts_ms && valid_files.contains(entry.session_file.as_str()) {
                    kept.push_str(line);
                    kept.push('\n');
                }
            }
        }
        let tmp = path.with_extension("jsonl.tmp");
        if fs::write(&tmp, kept).is_ok() {
            let _ = atomic_replace(&tmp, &path);
        }
    }

    pub fn refresh_cached_stats(&mut self) {
        let sessions = Self::list_sessions(&self.root);
        self.cached_session_count = sessions.len();
        self.cached_total_bytes = sessions.iter().map(|s| s.file_size_bytes).sum();
        let spike_path = Self::spike_log_path(&self.root);
        self.cached_spike_events = fs::read_to_string(&spike_path)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
    }

    /// List all archived sessions (newest-first), self-healing from `sessions/` if `index.json`
    /// is absent or out of sync.
    pub fn list_sessions(root: &Path) -> Vec<FlightArchiveSessionSummary> {
        let sdir = Self::sessions_dir(root);
        let mut by_name: HashMap<String, FlightArchiveSessionSummary> = HashMap::new();
        let mut index_dirty = false;

        if let Ok(raw) = fs::read_to_string(Self::index_path(root)) {
            if let Ok(idx) = serde_json::from_str::<FlightArchiveIndex>(&raw) {
                for s in idx.sessions {
                    if validate_archive_filename(&s.file_name) && sdir.join(&s.file_name).is_file()
                    {
                        by_name.insert(s.file_name.clone(), s);
                    } else {
                        index_dirty = true;
                    }
                }
            }
        }

        // Discover any unindexed `.rtflight.json` files inside `sessions/`
        if let Ok(rd) = fs::read_dir(&sdir) {
            for ent in rd.flatten() {
                let path = ent.path();
                if !path.is_file() {
                    continue;
                }
                let Some(fname) = path.file_name().and_then(|n| n.to_str()).map(str::to_string)
                else {
                    continue;
                };
                if !fname.ends_with(".rtflight.json") || !validate_archive_filename(&fname) {
                    continue;
                }
                let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
                let needs_scan = by_name
                    .get(&fname)
                    .is_none_or(|cur| cur.file_size_bytes != size);
                if needs_scan {
                    if let Ok(rec) = FlightRecorder::import_from_file(&path) {
                        let summary = summarize_session(&fname, &rec.hostname, &rec.frames, size);
                        by_name.insert(fname, summary);
                        index_dirty = true;
                    }
                }
            }
        }

        let mut list: Vec<FlightArchiveSessionSummary> = by_name.into_values().collect();
        list.sort_by_key(|s| std::cmp::Reverse(s.ended_ms));

        if index_dirty && root.is_dir() {
            let idx = FlightArchiveIndex {
                format_version: ARCHIVE_INDEX_VERSION,
                sessions: list.clone(),
            };
            let _ = write_json_atomic(&Self::index_path(root), &idx);
        }
        list
    }

    /// Load recent cross-session spike & bookmark events (newest-first, bounded by `limit`).
    pub fn load_spike_events(root: &Path, limit: usize) -> Vec<FlightSpikeLogEntry> {
        let Ok(raw) = fs::read_to_string(Self::spike_log_path(root)) else {
            return Vec::new();
        };
        let mut entries: Vec<FlightSpikeLogEntry> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<FlightSpikeLogEntry>(l).ok())
            .collect();
        entries.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.frame_seq.cmp(&a.frame_seq))
        });
        if limit > 0 && entries.len() > limit {
            entries.truncate(limit);
        }
        entries
    }

    /// Load a single archived session safely (rejects any path traversal characters).
    pub fn load_session(root: &Path, file_name: &str) -> std::io::Result<FlightRecordingFile> {
        if !validate_archive_filename(file_name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid archive session filename",
            ));
        }
        let path = Self::sessions_dir(root).join(file_name);
        FlightRecorder::import_from_file(&path)
    }

    /// Delete a single archived session file and prune its references from `index.json` and `spike_events.jsonl`.
    pub fn delete_session(root: &Path, file_name: &str) -> std::io::Result<()> {
        if !validate_archive_filename(file_name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid archive session filename",
            ));
        }
        let path = Self::sessions_dir(root).join(file_name);
        if path.exists() {
            fs::remove_file(&path)?;
        }
        let mut sessions = Self::list_sessions(root);
        sessions.retain(|s| s.file_name != file_name);
        let idx = FlightArchiveIndex {
            format_version: ARCHIVE_INDEX_VERSION,
            sessions: sessions.clone(),
        };
        let _ = write_json_atomic(&Self::index_path(root), &idx);
        let valid_files: HashSet<&str> = sessions.iter().map(|s| s.file_name.as_str()).collect();
        Self::compact_spike_log(root, &valid_files, 0);
        Ok(())
    }
}

pub fn validate_archive_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && name.ends_with(".rtflight.json")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
}

fn summarize_session(
    file_name: &str,
    hostname: &str,
    frames: &[FlightFrame],
    file_size_bytes: u64,
) -> FlightArchiveSessionSummary {
    let started_ms = frames.first().map_or(0, |f| f.timestamp_ms);
    let ended_ms = frames.last().map_or(started_ms, |f| f.timestamp_ms);
    let mut spike_count = 0usize;
    let mut marker_count = 0usize;
    let mut peak_cpu = 0.0_f32;
    let mut peak_ram = 0.0_f32;
    for f in frames {
        if !f.spikes.is_empty() || !f.gpu_spikes.is_empty() {
            spike_count += 1;
        }
        if f.marker_note.is_some() {
            marker_count += 1;
        }
        if f.cpu_pct.is_finite() && f.cpu_pct > peak_cpu {
            peak_cpu = f.cpu_pct;
        }
        if f.ram_pct.is_finite() && f.ram_pct > peak_ram {
            peak_ram = f.ram_pct;
        }
    }
    FlightArchiveSessionSummary {
        file_name: file_name.to_string(),
        started_ms,
        ended_ms,
        hostname: hostname.to_string(),
        frame_count: frames.len(),
        file_size_bytes,
        spike_count,
        marker_count,
        peak_cpu_pct: peak_cpu,
        peak_ram_pct: peak_ram,
        gpu_peaks: compute_gpu_summaries(frames),
    }
}

fn build_spike_log_entry(frame: &FlightFrame, session_file: &str) -> FlightSpikeLogEntry {
    let top_cpu_process = frame
        .top_processes_cpu
        .first()
        .map(|p| format!("{} ({}) {:.1}%", p.name, p.pid, p.cpu_pct));
    let top_net_process = frame
        .top_processes_net
        .first()
        .map(|p| format!("{} ({})", p.name, p.pid));
    FlightSpikeLogEntry {
        timestamp_ms: frame.timestamp_ms,
        session_file: session_file.to_string(),
        frame_seq: frame.seq,
        cpu_pct: frame.cpu_pct,
        ram_pct: frame.ram_pct,
        net_rx_bps: frame.net_rx_bps,
        net_tx_bps: frame.net_tx_bps,
        disk_read_bps: frame.disk_read_bps,
        disk_write_bps: frame.disk_write_bps,
        spikes: frame.spikes.clone(),
        gpu_spikes: frame.gpu_spikes.clone(),
        marker_note: frame.marker_note.clone(),
        top_cpu_process,
        top_net_process,
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, payload: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let json = serde_json::to_string_pretty(payload)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    fs::write(&tmp, json)?;
    atomic_replace(&tmp, path)
}

fn atomic_replace(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if fs::rename(tmp, dst).is_err() {
            if dst.exists() {
                let _ = fs::remove_file(dst);
            }
            fs::rename(tmp, dst)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_frame(ts: u64, cpu: f32, ram: f32, rx: f64, conns: usize) -> FlightFrame {
        FlightFrame {
            seq: 0,
            timestamp_ms: ts,
            cpu_pct: cpu,
            per_core_pct: vec![cpu],
            ram_pct: ram,
            ram_used_bytes: 0,
            top_gpu_pct: None,
            gpus: Vec::new(),
            net_rx_bps: rx,
            net_tx_bps: 0.0,
            disk_read_bps: 0.0,
            disk_write_bps: 0.0,
            active_connections: conns,
            process_count: 10,
            active_rules: 0,
            spikes: Vec::new(),
            gpu_spikes: Vec::new(),
            marker_note: None,
            top_processes_cpu: Vec::new(),
            top_processes_net: Vec::new(),
            top_destinations: Vec::new(),
        }
    }

    fn mk_gpu(index: usize, name: &str, util: f32, vram_used_gb: u64, vram_total_gb: u64) -> FlightGpuEntry {
        const GB: u64 = 1024 * 1024 * 1024;
        FlightGpuEntry {
            index,
            name: name.to_string(),
            vendor: "AMD".to_string(),
            utilization_pct: Some(util),
            engine_3d_pct: Some(util),
            engine_compute_pct: Some(util * 0.5),
            engine_copy_pct: Some(2.0),
            engine_video_pct: Some(0.0),
            vram_used_bytes: vram_used_gb * GB,
            vram_total_bytes: vram_total_gb * GB,
            temperature_c: Some(62.0),
        }
    }

    #[test]
    fn test_flight_recorder_detects_spikes_and_roundtrips() {
        let mut rec = FlightRecorder::new(60, 80.0);
        for i in 0..8 {
            rec.push(mk_frame(i * 1000, 15.0, 40.0, 10_000.0, 20));
        }
        rec.push(mk_frame(9000, 92.0, 93.0, 5_000_000.0, 55));

        let frames = rec.snapshot_frames();
        assert_eq!(frames.len(), 9);
        let last = frames.last().unwrap();
        assert!(last.spikes.contains(&SpikeKind::CpuSpike));
        assert!(last.spikes.contains(&SpikeKind::MemoryHigh));
        assert!(last.spikes.contains(&SpikeKind::NetworkBurst));
        assert!(last.spikes.contains(&SpikeKind::ConnectionBurst));

        let p = std::env::temp_dir().join(format!("rt_flight_{}.json", uuid::Uuid::new_v4()));
        FlightRecorder::export_to_file(&frames, &p, "test-host").unwrap();
        let loaded = FlightRecorder::import_from_file(&p).unwrap();
        assert_eq!(loaded.frames.len(), 9);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn test_per_gpu_spike_checks_and_summaries() {
        let mut rec = FlightRecorder::with_thresholds(120, 80.0, 90.0);
        // Warm up 6 calm frames across 2 GPUs
        for i in 0..6u64 {
            let mut f = mk_frame(1_700_000_000_000 + i * 1000, 18.0, 42.0, 1000.0, 10);
            f.gpus = vec![
                mk_gpu(0, "AMD Radeon RX 9070 XT", 12.0, 4, 16),
                mk_gpu(1, "AMD Radeon AI PRO R9700", 8.0, 6, 32),
            ];
            rec.push(f);
        }
        // Frame 6: GPU 0 hits LoadHigh (96%), GPU 1 hits LoadBurst (68% from ~8% baseline) + VramHigh (30/32 GB = 93.75%)
        let mut spike_f = mk_frame(1_700_000_006_000, 30.0, 50.0, 1000.0, 10);
        spike_f.gpus = vec![
            mk_gpu(0, "AMD Radeon RX 9070 XT", 96.0, 8, 16),
            mk_gpu(1, "AMD Radeon AI PRO R9700", 68.0, 30, 32),
        ];
        let pushed = rec.push(spike_f).unwrap();
        assert!(pushed.spikes.contains(&SpikeKind::GpuSpike));
        assert!(pushed
            .gpu_spikes
            .iter()
            .any(|s| s.gpu_index == 0 && s.kind == GpuSpikeReason::LoadHigh));
        assert!(pushed
            .gpu_spikes
            .iter()
            .any(|s| s.gpu_index == 1 && s.kind == GpuSpikeReason::LoadBurst));
        assert!(pushed
            .gpu_spikes
            .iter()
            .any(|s| s.gpu_index == 1 && s.kind == GpuSpikeReason::VramHigh));

        let summaries = compute_gpu_summaries(&rec.snapshot_frames());
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].gpu_index, 0);
        assert!((summaries[0].peak_util_pct - 96.0).abs() < 0.01);
        assert_eq!(summaries[0].spike_count, 1);
        assert_eq!(summaries[1].gpu_index, 1);
        assert_eq!(summaries[1].load_spike_count, 1);
        assert_eq!(summaries[1].vram_spike_count, 1);
        assert_eq!(summaries[1].spike_count, 1);
    }

    #[test]
    fn test_flight_archive_manager_records_loads_and_deletes_safely() {
        let root = std::env::temp_dir().join(format!("rt_archive_{}", uuid::Uuid::new_v4()));
        let mut rec = FlightRecorder::with_thresholds(120, 80.0, 88.0);
        let mut mgr = FlightArchiveManager::new(root.clone(), true, 14, 250, "workstation".into());
        let now_ms = crate::types::current_timestamp_ms();

        for i in 0..8u64 {
            let mut f = mk_frame(now_ms + i * 1000, if i == 6 { 94.0 } else { 20.0 }, 45.0, 5000.0, 12);
            f.gpus = vec![
                mk_gpu(0, "AMD Radeon RX 9070 XT", if i == 7 { 95.0 } else { 15.0 }, 4, 16),
                mk_gpu(1, "NVIDIA RTX 4090", 22.0, 6, 24),
            ];
            if let Some(pushed) = rec.push(f) {
                mgr.on_frame(&pushed);
            }
        }
        mgr.flush_now();

        let sessions = FlightArchiveManager::list_sessions(&root);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].frame_count, 8);
        assert_eq!(sessions[0].spike_count, 2);
        assert_eq!(sessions[0].gpu_peaks.len(), 2);
        assert_eq!(sessions[0].gpu_peaks[0].spike_count, 1);
        assert_eq!(sessions[0].gpu_peaks[1].spike_count, 0);

        let events = FlightArchiveManager::load_spike_events(&root, 50);
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.spikes.contains(&SpikeKind::CpuSpike)));
        assert!(events
            .iter()
            .any(|e| e.gpu_spikes.iter().any(|g| g.gpu_index == 0)));

        // Reload full archived session
        let loaded = FlightArchiveManager::load_session(&root, &sessions[0].file_name).unwrap();
        assert_eq!(loaded.frames.len(), 8);
        assert_eq!(loaded.frames[0].gpus.len(), 2);

        // Path traversal must always be rejected
        assert!(FlightArchiveManager::load_session(&root, "../evil.rtflight.json").is_err());
        assert!(FlightArchiveManager::delete_session(&root, "..\\evil.rtflight.json").is_err());

        // Delete session cleans index and spike log
        FlightArchiveManager::delete_session(&root, &sessions[0].file_name).unwrap();
        assert!(FlightArchiveManager::list_sessions(&root).is_empty());
        assert!(FlightArchiveManager::load_spike_events(&root, 50).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_legacy_v1_recording_imports_cleanly() {
        let legacy_json = r#"{
            "format_version": 1,
            "exported_at": "2026-01-01T00:00:00Z",
            "hostname": "legacy-box",
            "frames": [{
                "seq": 1,
                "timestamp_ms": 1700000000000,
                "cpu_pct": 42.0,
                "per_core_pct": [42.0],
                "ram_pct": 55.0,
                "ram_used_bytes": 1000,
                "top_gpu_pct": 77.0,
                "net_rx_bps": 100.0,
                "net_tx_bps": 50.0,
                "disk_read_bps": 0.0,
                "disk_write_bps": 0.0,
                "active_connections": 5,
                "process_count": 40,
                "active_rules": 2,
                "spikes": [],
                "top_processes_cpu": [],
                "top_processes_net": [],
                "top_destinations": []
            }]
        }"#;
        let parsed: FlightRecordingFile = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.frames.len(), 1);
        assert!(parsed.frames[0].gpus.is_empty());
        assert!(parsed.frames[0].gpu_spikes.is_empty());
        let sums = compute_gpu_summaries(&parsed.frames);
        assert_eq!(sums.len(), 1);
        assert!((sums[0].peak_util_pct - 77.0).abs() < 0.01);
    }
}
