/// Integrated TMOG-inspired Hardware Benchmarks (CPU Single/Multi, Memory Bandwidth, Disk R/W).
/// Runs safely in a background thread with live status and persistent JSON history.
use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub timestamp: String,
    pub kind: String,
    pub primary_value: String,
    pub score: u64,
    pub detail: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BenchmarkState {
    pub running: bool,
    pub current_label: String,
    pub progress: f32,
    pub last_error: Option<String>,
    pub history: Vec<BenchmarkResult>,
}

pub struct BenchmarkRunner {
    state: Arc<Mutex<BenchmarkState>>,
    history_path: PathBuf,
}

impl BenchmarkRunner {
    pub fn new() -> Self {
        let history_path = AppConfig::config_dir().join("benchmarks.json");
        let history: Vec<BenchmarkResult> = std::fs::read_to_string(&history_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            state: Arc::new(Mutex::new(BenchmarkState {
                history,
                ..Default::default()
            })),
            history_path,
        }
    }

    pub fn snapshot(&self) -> BenchmarkState {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear_history(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.history.clear();
        }
        let _ = std::fs::remove_file(&self.history_path);
    }

    fn save_history(path: &PathBuf, history: &[BenchmarkResult]) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(history) {
            let _ = std::fs::write(path, json);
        }
    }

    pub fn run_cpu_benchmark(&self, multi_core: bool) {
        {
            let mut g = self.state.lock().unwrap();
            if g.running {
                return;
            }
            g.running = true;
            g.progress = 0.1;
            g.last_error = None;
            g.current_label = if multi_core {
                "Running Multi-Core CPU Benchmark...".to_string()
            } else {
                "Running Single-Core CPU Benchmark...".to_string()
            };
        }
        let state = Arc::clone(&self.state);
        let hpath = self.history_path.clone();

        let _ = std::thread::Builder::new()
            .name("rt-bench-cpu".to_string())
            .spawn(move || {
                let threads = if multi_core {
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4)
                } else {
                    1
                };
                let start = Instant::now();
                let window = Duration::from_millis(1200);
                let mut handles = Vec::with_capacity(threads);
                for t in 0..threads {
                    handles.push(std::thread::spawn(move || -> u64 {
                        let mut acc: u64 = 0x9E37_79B9_7F4A_7C15u64.wrapping_add(t as u64);
                        let mut f_acc: f64 = 1.000_001 + (t as f64 * 0.001);
                        let mut iters = 0u64;
                        let deadline = Instant::now() + window;
                        while Instant::now() < deadline {
                            for _ in 0..4096 {
                                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                                acc ^= acc >> 17;
                                acc = acc.rotate_left(13);
                                f_acc = (f_acc * 1.000_000_1).sin().abs() + 1.0;
                            }
                            iters += 4096;
                        }
                        std::hint::black_box((acc, f_acc));
                        iters
                    }));
                }
                let mut total_ops = 0u64;
                for h in handles {
                    total_ops = total_ops.saturating_add(h.join().unwrap_or(0));
                }
                let elapsed = start.elapsed();
                let mops = (total_ops as f64 / elapsed.as_secs_f64()) / 1_000_000.0;
                let score = (mops * 100.0) as u64;
                let res = BenchmarkResult {
                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    kind: if multi_core {
                        format!("CPU Multi ({threads}T)")
                    } else {
                        "CPU Single (1T)".to_string()
                    },
                    primary_value: format!("{mops:.2} Mops/s"),
                    score,
                    detail: format!(
                        "{threads} thread(s), {:.1}M mixed int+trig ops",
                        total_ops as f64 / 1e6
                    ),
                    duration_ms: elapsed.as_millis() as u64,
                };
                if let Ok(mut g) = state.lock() {
                    g.running = false;
                    g.progress = 1.0;
                    g.current_label = "Completed".to_string();
                    g.history.insert(0, res);
                    g.history.truncate(40);
                    Self::save_history(&hpath, &g.history);
                }
            });
    }

    pub fn run_memory_benchmark(&self) {
        {
            let mut g = self.state.lock().unwrap();
            if g.running {
                return;
            }
            g.running = true;
            g.progress = 0.1;
            g.last_error = None;
            g.current_label = "Running Memory Bandwidth Benchmark (256 MB, DRAM)...".to_string();
        }
        let state = Arc::clone(&self.state);
        let hpath = self.history_path.clone();

        let state_err = Arc::clone(&self.state);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-bench-mem".to_string())
            .spawn(move || {
                let start_all = Instant::now();
                // 256 MB per buffer (512 MB total working set) exceeds modern L3 / 3D V-Cache
                let bytes: usize = 256 * 1024 * 1024;
                let count = bytes / 8;
                let mut src: Vec<u64> = Vec::new();
                let mut dst: Vec<u64> = Vec::new();
                if src.try_reserve_exact(count).is_err() || dst.try_reserve_exact(count).is_err() {
                    if let Ok(mut g) = state.lock() {
                        g.running = false;
                        g.progress = 0.0;
                        g.last_error =
                            Some("Insufficient free RAM for 512 MB memory benchmark".to_string());
                        g.current_label = "Aborted".to_string();
                    }
                    return;
                }
                src.resize(count, 0);
                dst.resize(count, 0);

                // Sequential write
                let tw = Instant::now();
                for (i, slot) in src.iter_mut().enumerate() {
                    *slot = (i as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
                }
                let write_gbps = (bytes as f64 / tw.elapsed().as_secs_f64().max(1e-9)) / 1e9;
                std::hint::black_box(&src);

                if let Ok(mut g) = state.lock() {
                    g.progress = 0.5;
                }

                // Sequential copy (3 passes)
                let tc = Instant::now();
                for _ in 0..3 {
                    dst.copy_from_slice(&src);
                    std::hint::black_box(&dst);
                }
                let copy_gbps = ((bytes as f64 * 3.0) / tc.elapsed().as_secs_f64().max(1e-9)) / 1e9;

                // Sequential read
                let tr = Instant::now();
                let mut sum = 0u64;
                for chunk in dst.chunks_exact(8) {
                    sum = sum
                        .wrapping_add(chunk[0])
                        .wrapping_add(chunk[1])
                        .wrapping_add(chunk[2])
                        .wrapping_add(chunk[3])
                        .wrapping_add(chunk[4])
                        .wrapping_add(chunk[5])
                        .wrapping_add(chunk[6])
                        .wrapping_add(chunk[7]);
                }
                std::hint::black_box(sum);
                let read_gbps = (bytes as f64 / tr.elapsed().as_secs_f64().max(1e-9)) / 1e9;

                let res = BenchmarkResult {
                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    kind: "Memory (256 MB 1T)".to_string(),
                    primary_value: format!("{copy_gbps:.2} GB/s copy"),
                    score: (copy_gbps * 1000.0) as u64,
                    detail: format!(
                        "256 MB/buffer (512 MB working set, 1T) · Write: {write_gbps:.2} GB/s | Read: {read_gbps:.2} GB/s | Copy: {copy_gbps:.2} GB/s"
                    ),
                    duration_ms: start_all.elapsed().as_millis() as u64,
                };
                if let Ok(mut g) = state.lock() {
                    g.running = false;
                    g.progress = 1.0;
                    g.current_label = "Completed".to_string();
                    g.history.insert(0, res);
                    g.history.truncate(40);
                    Self::save_history(&hpath, &g.history);
                }
            })
        {
            if let Ok(mut g) = state_err.lock() {
                g.running = false;
                g.last_error = Some(format!("Failed to spawn benchmark thread: {e}"));
                g.current_label = "Aborted".to_string();
            }
        }
    }

    pub fn run_disk_benchmark(&self, dir: PathBuf) {
        {
            let mut g = self.state.lock().unwrap();
            if g.running {
                return;
            }
            g.running = true;
            g.progress = 0.1;
            g.last_error = None;
            g.current_label = format!("Running Disk Seq R/W (64 MB in {})...", dir.display());
        }
        let state = Arc::clone(&self.state);
        let hpath = self.history_path.clone();

        let _ = std::thread::Builder::new()
            .name("rt-bench-disk".to_string())
            .spawn(move || {
                let start_all = Instant::now();
                let file_path = dir.join(format!("rustytrace_bench_{}.tmp", uuid::Uuid::new_v4()));
                let total_bytes: usize = 64 * 1024 * 1024;
                // 4096-byte page-aligned 1 MB buffer required by Windows FILE_FLAG_NO_BUFFERING
                #[repr(align(4096))]
                struct AlignedPage(#[allow(dead_code)] [u8; 4096]);
                let pages = 256usize; // 256 * 4096 = 1 MiB
                let mut w_pages: Vec<AlignedPage> = (0..pages)
                    .map(|_| AlignedPage([0xA5u8; 4096]))
                    .collect();
                let block: &[u8] = unsafe {
                    std::slice::from_raw_parts(
                        w_pages.as_mut_ptr() as *const u8,
                        pages * 4096,
                    )
                };

                let outcome: std::io::Result<(f64, f64, bool)> = (|| {
                    #[allow(unused_mut)]
                    let mut unbuffered = false;
                    let tw = Instant::now();
                    {
                        #[cfg(windows)]
                        let mut f = {
                            use std::os::windows::fs::OpenOptionsExt;
                            const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
                            const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
                            match std::fs::OpenOptions::new()
                                .write(true)
                                .create(true)
                                .truncate(true)
                                .custom_flags(FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH)
                                .open(&file_path)
                            {
                                Ok(fh) => {
                                    unbuffered = true;
                                    fh
                                }
                                Err(_) => std::fs::File::create(&file_path)?,
                            }
                        };
                        #[cfg(not(windows))]
                        let mut f = std::fs::File::create(&file_path)?;

                        for _ in 0..64 {
                            f.write_all(block)?;
                        }
                        if !unbuffered {
                            f.sync_all()?;
                        }
                    }
                    let write_mbps =
                        (total_bytes as f64 / tw.elapsed().as_secs_f64()) / (1024.0 * 1024.0);

                    if let Ok(mut g) = state.lock() {
                        g.progress = 0.6;
                    }

                    let mut r_pages: Vec<AlignedPage> = (0..pages)
                        .map(|_| AlignedPage([0u8; 4096]))
                        .collect();
                    let rbuf: &mut [u8] = unsafe {
                        std::slice::from_raw_parts_mut(
                            r_pages.as_mut_ptr() as *mut u8,
                            pages * 4096,
                        )
                    };
                    #[allow(unused_mut)]
                    let mut read_unbuffered = false;
                    let tr = Instant::now();
                    let mut read_total = 0usize;
                    {
                        #[cfg(windows)]
                        let mut f = {
                            use std::os::windows::fs::OpenOptionsExt;
                            const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
                            match std::fs::OpenOptions::new()
                                .read(true)
                                .custom_flags(FILE_FLAG_NO_BUFFERING)
                                .open(&file_path)
                            {
                                Ok(fh) => {
                                    read_unbuffered = true;
                                    fh
                                }
                                Err(_) => std::fs::File::open(&file_path)?,
                            }
                        };
                        #[cfg(not(windows))]
                        let mut f = std::fs::File::open(&file_path)?;

                        loop {
                            let n = f.read(rbuf)?;
                            if n == 0 {
                                break;
                            }
                            read_total += n;
                        }
                    }
                    std::hint::black_box(&r_pages);
                    let read_mbps =
                        (read_total as f64 / tr.elapsed().as_secs_f64()) / (1024.0 * 1024.0);
                    Ok((write_mbps, read_mbps, unbuffered && read_unbuffered))
                })();

                let _ = std::fs::remove_file(&file_path);

                if let Ok(mut g) = state.lock() {
                    g.running = false;
                    g.progress = 1.0;
                    match outcome {
                        Ok((w, r, direct)) => {
                            let mode_lbl = if direct {
                                "direct unbuffered I/O"
                            } else {
                                "OS-cached buffered I/O"
                            };
                            g.current_label = "Completed".to_string();
                            g.history.insert(
                                0,
                                BenchmarkResult {
                                    timestamp: chrono::Local::now()
                                        .format("%Y-%m-%d %H:%M:%S")
                                        .to_string(),
                                    kind: format!("Disk Seq ({})", dir.display()),
                                    primary_value: format!("W {w:.0} / R {r:.0} MB/s"),
                                    score: ((w + r) * 5.0) as u64,
                                    detail: format!(
                                        "64 MB sequential ({mode_lbl}) · Write: {w:.1} MB/s | Read: {r:.1} MB/s"
                                    ),
                                    duration_ms: start_all.elapsed().as_millis() as u64,
                                },
                            );
                            g.history.truncate(40);
                            Self::save_history(&hpath, &g.history);
                        }
                        Err(e) => {
                            g.last_error = Some(format!("Disk benchmark failed: {e}"));
                            g.current_label = "Error".to_string();
                        }
                    }
                }
            });
    }
}

impl Default for BenchmarkRunner {
    fn default() -> Self {
        Self::new()
    }
}
