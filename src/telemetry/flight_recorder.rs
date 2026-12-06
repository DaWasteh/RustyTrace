/// TMOG Pro-inspired Flight Recorder: continuous timestamped telemetry ring buffer
/// with automatic spike detection, pause/rewind/step-through, and JSON export/import.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// One second (tick) recorded inside the Flight Recorder ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightFrame {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub cpu_pct: f32,
    pub per_core_pct: Vec<f32>,
    pub ram_pct: f32,
    pub ram_used_bytes: u64,
    pub top_gpu_pct: Option<f32>,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub active_connections: usize,
    pub process_count: usize,
    pub active_rules: usize,
    pub spikes: Vec<SpikeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_note: Option<String>,
    pub top_processes_cpu: Vec<FlightProcessEntry>,
    pub top_processes_net: Vec<FlightProcessEntry>,
    pub top_destinations: Vec<FlightDestinationEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecordingFile {
    pub format_version: u32,
    pub exported_at: String,
    pub hostname: String,
    pub frames: Vec<FlightFrame>,
}

/// Thread-owned ring buffer of `FlightFrame`s.
pub struct FlightRecorder {
    capacity: usize,
    frames: VecDeque<FlightFrame>,
    next_seq: u64,
    pub recording: bool,
    pub cpu_spike_threshold: f32,
    rolling_net_bps: f64,
    rolling_disk_bps: f64,
    prev_conn_count: usize,
}

impl FlightRecorder {
    pub fn new(capacity: usize, cpu_spike_threshold: f32) -> Self {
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
            rolling_net_bps: 0.0,
            rolling_disk_bps: 0.0,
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
        self.prev_conn_count = 0;
    }

    /// Tag the most recently recorded frame with a manual user bookmark label.
    pub fn drop_marker(&mut self, note: String) -> Option<u64> {
        let clean = note.trim();
        let label = if clean.is_empty() {
            "Bookmark".to_string()
        } else {
            clean.chars().take(80).collect()
        };
        let last = self.frames.back_mut()?;
        last.marker_note = Some(label);
        Some(last.seq)
    }

    /// Append a new frame and run automatic anomaly/spike tagging.
    pub fn push(&mut self, mut frame: FlightFrame) {
        if !self.recording {
            return;
        }
        frame.seq = self.next_seq;
        self.next_seq += 1;

        let mut spikes = Vec::new();
        if frame.cpu_pct >= self.cpu_spike_threshold {
            spikes.push(SpikeKind::CpuSpike);
        }
        if frame.ram_pct >= 90.0 {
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
        if frame.top_gpu_pct.is_some_and(|g| g.is_finite() && g >= 92.0) {
            spikes.push(SpikeKind::GpuSpike);
        }
        frame.spikes = spikes;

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
        self.frames.push_back(frame);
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

    pub fn export_to_file(frames: &[FlightFrame], path: &Path, hostname: &str) -> std::io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let payload = FlightRecordingFile {
            format_version: 1,
            exported_at: chrono::Utc::now().to_rfc3339(),
            hostname: hostname.to_string(),
            frames: frames.to_vec(),
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        std::fs::write(path, json)
    }

    pub fn import_from_file(path: &Path) -> std::io::Result<FlightRecordingFile> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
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
            net_rx_bps: rx,
            net_tx_bps: 0.0,
            disk_read_bps: 0.0,
            disk_write_bps: 0.0,
            active_connections: conns,
            process_count: 10,
            active_rules: 0,
            spikes: Vec::new(),
            marker_note: None,
            top_processes_cpu: Vec::new(),
            top_processes_net: Vec::new(),
            top_destinations: Vec::new(),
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
        let _ = std::fs::remove_file(&p);
    }
}
