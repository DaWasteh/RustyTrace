/// Non-blocking asynchronous directory disk-space analyzer for the TMOG Storage Treemap view.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct DiskItem {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
    pub children: Vec<DiskItem>,
}

#[derive(Debug, Clone, Default)]
pub struct DiskScanProgress {
    pub running: bool,
    pub root: String,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub result: Option<DiskItem>,
}

pub struct DiskAnalyzer {
    state: Arc<Mutex<DiskScanProgress>>,
    cancel: Arc<Mutex<Arc<AtomicBool>>>,
    generation: Arc<AtomicU64>,
    files_counter: Arc<AtomicU64>,
    bytes_counter: Arc<AtomicU64>,
}

impl DiskAnalyzer {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DiskScanProgress::default())),
            cancel: Arc::new(Mutex::new(Arc::new(AtomicBool::new(false)))),
            generation: Arc::new(AtomicU64::new(0)),
            files_counter: Arc::new(AtomicU64::new(0)),
            bytes_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn cancel(&self) {
        if let Ok(tok) = self.cancel.lock() {
            tok.store(true, Ordering::SeqCst);
        }
        if let Ok(mut g) = self.state.lock() {
            if g.running {
                g.running = false;
                g.error = Some("Scan cancelled".to_string());
            }
        }
    }

    pub fn start_scan(&self, root: PathBuf) {
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut prev) = self.cancel.lock() {
            prev.store(true, Ordering::SeqCst);
            *prev = Arc::clone(&cancel);
        }
        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_ref = Arc::clone(&self.generation);
        let state = Arc::clone(&self.state);
        let files_c = Arc::clone(&self.files_counter);
        let bytes_c = Arc::clone(&self.bytes_counter);
        files_c.store(0, Ordering::Relaxed);
        bytes_c.store(0, Ordering::Relaxed);

        if let Ok(mut guard) = state.lock() {
            *guard = DiskScanProgress {
                running: true,
                root: root.display().to_string(),
                files_scanned: 0,
                bytes_scanned: 0,
                elapsed_ms: 0,
                error: None,
                result: None,
            };
        }

        let _ = std::thread::Builder::new()
            .name("rt-disk-scan".to_string())
            .spawn(move || {
                let start = std::time::Instant::now();
                if !root.exists() {
                    if gen_ref.load(Ordering::SeqCst) == my_gen {
                        if let Ok(mut g) = state.lock() {
                            g.running = false;
                            g.error = Some(format!("Path does not exist: {}", root.display()));
                        }
                    }
                    return;
                }
                let node = scan_dir(&root, 0, 2, &cancel, &files_c, &bytes_c);
                let was_cancelled = cancel.load(Ordering::SeqCst);
                let elapsed = start.elapsed().as_millis() as u64;
                if gen_ref.load(Ordering::SeqCst) == my_gen {
                    if let Ok(mut g) = state.lock() {
                        g.running = false;
                        g.files_scanned = files_c.load(Ordering::Relaxed);
                        g.bytes_scanned = bytes_c.load(Ordering::Relaxed);
                        g.elapsed_ms = elapsed;
                        if was_cancelled {
                            g.error = Some("Scan cancelled (partial result)".to_string());
                        }
                        g.result = Some(node);
                    }
                }
            });
    }

    pub fn snapshot(&self) -> DiskScanProgress {
        let mut s = self.state.lock().map(|g| g.clone()).unwrap_or_default();
        if s.running {
            s.files_scanned = self.files_counter.load(Ordering::Relaxed);
            s.bytes_scanned = self.bytes_counter.load(Ordering::Relaxed);
        }
        s
    }
}

impl Default for DiskAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

fn scan_dir(
    path: &Path,
    depth: usize,
    keep_children_depth: usize,
    cancel: &AtomicBool,
    files_c: &AtomicU64,
    bytes_c: &AtomicU64,
) -> DiskItem {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(String::from)
        .unwrap_or_else(|| path.display().to_string());

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut children = Vec::new();

    if cancel.load(Ordering::Relaxed) || depth > 24 {
        return DiskItem {
            name,
            path: path.to_path_buf(),
            size_bytes: 0,
            file_count: 0,
            is_dir: true,
            children,
        };
    }

    let Ok(rd) = std::fs::read_dir(path) else {
        return DiskItem {
            name,
            path: path.to_path_buf(),
            size_bytes: 0,
            file_count: 0,
            is_dir: true,
            children,
        };
    };

    for entry in rd.flatten() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        // Skip symlinks / Windows reparse points to avoid infinite recursion
        if meta.file_type().is_symlink() {
            continue;
        }
        let ep = entry.path();
        if meta.is_dir() {
            let child = scan_dir(&ep, depth + 1, keep_children_depth, cancel, files_c, bytes_c);
            total_bytes = total_bytes.saturating_add(child.size_bytes);
            total_files = total_files.saturating_add(child.file_count);
            if depth < keep_children_depth && child.size_bytes > 0 {
                children.push(child);
            }
        } else if meta.is_file() {
            let sz = meta.len();
            total_bytes = total_bytes.saturating_add(sz);
            total_files = total_files.saturating_add(1);
            files_c.fetch_add(1, Ordering::Relaxed);
            bytes_c.fetch_add(sz, Ordering::Relaxed);
            if depth < keep_children_depth && sz > 0 {
                children.push(DiskItem {
                    name: entry.file_name().to_string_lossy().to_string(),
                    path: ep,
                    size_bytes: sz,
                    file_count: 1,
                    is_dir: false,
                    children: Vec::new(),
                });
            }
        }
    }

    children.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    children.truncate(40);

    DiskItem {
        name,
        path: path.to_path_buf(),
        size_bytes: total_bytes,
        file_count: total_files,
        is_dir: true,
        children,
    }
}
