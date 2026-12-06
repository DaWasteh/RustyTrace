//! Application diagnostics: rotating file logging, bounded in-memory log viewer buffer,
//! dynamic runtime log-level switching, panic crash-report hook, and diagnostic export.
//!
//! Pure `std` + `tracing_subscriber` (zero extra crates). Because Windows release binaries use
//! `windows_subsystem = "windows"`, logs are always persisted to `%APPDATA%\rustytrace\logs\`
//! so startup errors, renderer fallbacks, and panics are never lost silently.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use chrono::Local;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{reload, EnvFilter, Registry};

/// Supported runtime log levels exposed in CLI flags and UI dropdowns.
pub const LOG_LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// Rotate `rustytrace.log` on startup when larger than 2 MiB.
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// Number of rotated backup files to keep (`rustytrace.1.log` .. `rustytrace.3.log`).
const MAX_LOG_BACKUPS: usize = 3;
/// Maximum number of log lines retained in memory for the in-app Debug Console (`F12`).
const RING_CAPACITY: usize = 600;

/// Parsed severity level for fast filtering & color-coding in the in-app Debug Console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Error => "ERR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DBG",
            Self::Trace => "TRC",
        }
    }

    pub fn parse_from_line(line: &str) -> Self {
        if line.contains(" ERROR ") || line.starts_with("ERROR ") || line.contains("[PANIC]") {
            Self::Error
        } else if line.contains(" WARN ") || line.starts_with("WARN ") {
            Self::Warn
        } else if line.contains(" DEBUG ") || line.starts_with("DEBUG ") {
            Self::Debug
        } else if line.contains(" TRACE ") || line.starts_with("TRACE ") {
            Self::Trace
        } else {
            Self::Info
        }
    }
}

/// Single formatted log line captured in the bounded ring buffer.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub seq: u64,
    pub level: LogLevel,
    pub line: String,
}

/// Runtime environment & active logging metadata shown in Settings / Debug Console.
#[derive(Debug, Clone)]
pub struct RuntimeDiagInfo {
    pub version: &'static str,
    pub os_arch: String,
    pub pid: u32,
    pub elevated: bool,
    pub debug_mode: bool,
    pub console_attached: bool,
    pub log_level: String,
    pub env_filter_override: Option<String>,
    pub logs_dir: PathBuf,
    pub log_file: PathBuf,
    pub active_renderer: String,
    pub renderer_fallback_note: Option<String>,
    pub last_crash_file: Option<PathBuf>,
    pub exe_path: String,
    pub work_dir: String,
}

type ReloadHandle = reload::Handle<EnvFilter, Registry>;

struct SharedLogState {
    file: Option<File>,
    ring: VecDeque<LogEntry>,
    partial_line: String,
}

static LOG_STATE: OnceLock<Mutex<SharedLogState>> = OnceLock::new();
static DIAG_INFO: OnceLock<Mutex<RuntimeDiagInfo>> = OnceLock::new();
static RELOAD_HANDLE: OnceLock<ReloadHandle> = OnceLock::new();
static ECHO_STDERR: AtomicBool = AtomicBool::new(false);
static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Return the canonical logs directory (`<config_dir>/rustytrace/logs`).
pub fn logs_dir() -> PathBuf {
    crate::config::AppConfig::config_path()
        .parent()
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| PathBuf::from("logs"))
}

/// Return the active rotating session log file path.
pub fn log_file_path() -> PathBuf {
    logs_dir().join("rustytrace.log")
}

/// Normalize arbitrary user/config log-level strings to a known lowercase level name.
pub fn normalize_log_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "err" => "error",
        "warn" | "warning" => "warn",
        "debug" | "dbg" => "debug",
        "trace" | "trc" => "trace",
        _ => "info",
    }
}

/// Build a readable `EnvFilter` directive that keeps noisy GPU/shader crates quiet unless
/// the user explicitly overrides `RUST_LOG`.
pub fn build_filter_directive(level: &str) -> String {
    let norm = normalize_log_level(level);
    match norm {
        "trace" => {
            "rustytrace=trace,eframe=info,egui_wgpu=warn,wgpu_core=warn,wgpu_hal=warn,naga=warn,info"
                .to_string()
        }
        "debug" => {
            "rustytrace=debug,eframe=info,egui_wgpu=warn,wgpu_core=warn,wgpu_hal=warn,naga=warn,info"
                .to_string()
        }
        "warn" => "warn".to_string(),
        "error" => "error".to_string(),
        _ => "rustytrace=info,wgpu_core=warn,wgpu_hal=warn,naga=warn,info".to_string(),
    }
}

/// Rotate `path` to `*.1.log` .. `*.<max_backups>.log` if it exceeds `max_bytes`.
pub fn rotate_log_if_needed(path: &Path, max_bytes: u64, max_backups: usize) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() < max_bytes || max_backups == 0 {
        return;
    }
    let backup_path = |idx: usize| -> PathBuf {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rustytrace");
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("log");
        path.with_file_name(format!("{stem}.{idx}.{ext}"))
    };

    let oldest = backup_path(max_backups);
    let _ = fs::remove_file(&oldest);
    for idx in (1..max_backups).rev() {
        let src = backup_path(idx);
        let dst = backup_path(idx + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let _ = fs::rename(path, backup_path(1));
}

fn find_latest_crash_file(dir: &Path) -> Option<PathBuf> {
    let mut crashes: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("crash-") && n.ends_with(".log"))
        })
        .collect();
    crashes.sort();
    crashes.pop()
}

/// Initialize global logging (`tracing` → rotating log file + in-memory ring buffer + optional
/// console stderr). Safe to call once at startup.
pub fn init(configured_level: &str, debug_mode: bool, console_attached: bool) {
    let dir = logs_dir();
    let _ = fs::create_dir_all(&dir);
    let file_path = dir.join("rustytrace.log");
    rotate_log_if_needed(&file_path, MAX_LOG_BYTES, MAX_LOG_BACKUPS);

    let mut file_handle = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file_path)
        .ok();
    if let Some(ref mut f) = file_handle {
        let banner = format!(
            "\n=== RustyTrace v{} session started at {} (pid={}, elevated={}, debug={}) ===\n",
            env!("CARGO_PKG_VERSION"),
            Local::now().format("%Y-%m-%d %H:%M:%S"),
            std::process::id(),
            crate::winmanifest::is_elevated(),
            debug_mode
        );
        let _ = f.write_all(banner.as_bytes());
        let _ = f.flush();
    }

    let _ = LOG_STATE.set(Mutex::new(SharedLogState {
        file: file_handle,
        ring: VecDeque::with_capacity(RING_CAPACITY),
        partial_line: String::new(),
    }));

    ECHO_STDERR.store(console_attached || !cfg!(windows), Ordering::Relaxed);

    let env_override = std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_level = normalize_log_level(configured_level).to_string();
    let initial_filter = match &env_override {
        Some(raw) => EnvFilter::try_new(raw)
            .unwrap_or_else(|_| EnvFilter::new(build_filter_directive(&effective_level))),
        None => EnvFilter::new(build_filter_directive(&effective_level)),
    };

    let (filter_layer, handle) = reload::Layer::new(initial_filter);
    let _ = RELOAD_HANDLE.set(handle);

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_timer(tracing_subscriber::fmt::time::LocalTime::rfc_3339())
        .with_ansi(false)
        .with_target(debug_mode)
        .with_writer(DiagMakeWriter);

    let subscriber = tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer);
    let _ = tracing::subscriber::set_global_default(subscriber);

    let last_crash = find_latest_crash_file(&dir);
    let info = RuntimeDiagInfo {
        version: env!("CARGO_PKG_VERSION"),
        os_arch: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        pid: std::process::id(),
        elevated: crate::winmanifest::is_elevated(),
        debug_mode,
        console_attached,
        log_level: effective_level,
        env_filter_override: env_override,
        logs_dir: dir,
        log_file: file_path,
        active_renderer: "initializing…".to_string(),
        renderer_fallback_note: None,
        last_crash_file: last_crash,
        exe_path: std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string()),
        work_dir: std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string()),
    };
    let _ = DIAG_INFO.set(Mutex::new(info));
}

/// Dynamically switch the live tracing log level at runtime (no restart required).
pub fn set_log_level(level: &str) -> &'static str {
    let norm = normalize_log_level(level);
    let directive = build_filter_directive(norm);
    if let Some(handle) = RELOAD_HANDLE.get() {
        if let Ok(new_filter) = EnvFilter::try_new(&directive) {
            let _ = handle.reload(new_filter);
        }
    }
    if let Some(lock) = DIAG_INFO.get() {
        if let Ok(mut g) = lock.lock() {
            g.log_level = norm.to_string();
        }
    }
    tracing::info!("Runtime log level switched to '{norm}' ({directive})");
    norm
}

/// Record the active GPU renderer / adapter label (e.g. `wgpu (Vulkan) — AMD Radeon RX 9070 XT`).
pub fn set_active_renderer(label: impl Into<String>) {
    let label = label.into();
    if let Some(lock) = DIAG_INFO.get() {
        if let Ok(mut g) = lock.lock() {
            g.active_renderer = label;
        }
    }
}

/// Record a renderer fallback warning note if the primary backend failed.
pub fn record_renderer_fallback(note: impl Into<String>) {
    let note = note.into();
    if let Some(lock) = DIAG_INFO.get() {
        if let Ok(mut g) = lock.lock() {
            g.renderer_fallback_note = Some(note);
        }
    }
}

/// Snapshot current runtime diagnostic metadata.
pub fn runtime_info() -> RuntimeDiagInfo {
    if let Some(lock) = DIAG_INFO.get() {
        if let Ok(g) = lock.lock() {
            return g.clone();
        }
    }
    let dir = logs_dir();
    RuntimeDiagInfo {
        version: env!("CARGO_PKG_VERSION"),
        os_arch: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        pid: std::process::id(),
        elevated: crate::winmanifest::is_elevated(),
        debug_mode: false,
        console_attached: false,
        log_level: "info".to_string(),
        env_filter_override: None,
        log_file: dir.join("rustytrace.log"),
        logs_dir: dir,
        active_renderer: "unknown".to_string(),
        renderer_fallback_note: None,
        last_crash_file: None,
        exe_path: String::new(),
        work_dir: String::new(),
    }
}

/// Return a snapshot of buffered log entries (oldest → newest) for the in-app Debug Console.
pub fn snapshot_logs() -> Vec<LogEntry> {
    let Some(lock) = LOG_STATE.get() else {
        return Vec::new();
    };
    lock.lock()
        .map(|g| g.ring.iter().cloned().collect())
        .unwrap_or_default()
}

/// Clear only the in-memory UI buffer (the on-disk `rustytrace.log` file remains intact).
pub fn clear_memory_logs() {
    if let Some(lock) = LOG_STATE.get() {
        if let Ok(mut g) = lock.lock() {
            g.ring.clear();
        }
    }
}

/// Build a plain-text support/diagnostics report suitable for clipboard export.
pub fn build_diagnostic_report(tail_lines: usize) -> String {
    let info = runtime_info();
    let logs = snapshot_logs();
    format_diagnostic_report(&info, &logs, tail_lines)
}

fn format_diagnostic_report(
    info: &RuntimeDiagInfo,
    logs: &[LogEntry],
    tail_lines: usize,
) -> String {
    let mut out = String::new();
    out.push_str("=== RustyTrace Diagnostics Report ===\n");
    out.push_str(&format!(
        "Timestamp: {}\n",
        Local::now().format("%Y-%m-%d %H:%M:%S")
    ));
    out.push_str(&format!("Version:   v{}\n", info.version));
    out.push_str(&format!("OS / Arch: {}\n", info.os_arch));
    out.push_str(&format!(
        "PID:       {} ({})\n",
        info.pid,
        if info.elevated { "Admin" } else { "Standard" }
    ));
    out.push_str(&format!("Renderer:  {}\n", info.active_renderer));
    if let Some(ref fb) = info.renderer_fallback_note {
        out.push_str(&format!("Fallback:  {fb}\n"));
    }
    out.push_str(&format!(
        "Log Level: {}{}\n",
        info.log_level,
        info.env_filter_override
            .as_ref()
            .map(|e| format!(" (RUST_LOG={e})"))
            .unwrap_or_default()
    ));
    out.push_str(&format!("Debug CLI: {}\n", info.debug_mode));
    out.push_str(&format!("Exe:       {}\n", info.exe_path));
    out.push_str(&format!("WorkDir:   {}\n", info.work_dir));
    out.push_str(&format!("Log File:  {}\n", info.log_file.display()));
    if let Some(ref crash) = info.last_crash_file {
        out.push_str(&format!("LastCrash: {}\n", crash.display()));
    }
    out.push_str(&format!(
        "\n--- Recent Log Lines (showing up to {tail_lines} of {}) ---\n",
        logs.len()
    ));
    let start = logs.len().saturating_sub(tail_lines);
    for entry in &logs[start..] {
        out.push_str(&entry.line);
        out.push('\n');
    }
    out
}

/// Install a global panic hook writing structured crash reports (`crash-*.log` + `rustytrace.log`)
/// with a forced backtrace and an optional native Windows error dialog.
pub fn install_panic_hook(allow_dialog: bool) {
    use std::cell::Cell;
    thread_local! {
        static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
    }
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        if IN_PANIC_HOOK.with(|c| c.replace(true)) {
            return;
        }
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                IN_PANIC_HOOK.with(|c| c.set(false));
            }
        }
        let _guard = ResetGuard;

        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("<unnamed>");
        let location = panic_info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = if let Some(s) = panic_info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = panic_info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        };
        let bt = std::backtrace::Backtrace::force_capture();
        // Use try_lock() everywhere inside the panic hook so panicking while holding
        // DIAG_INFO or LOG_STATE never deadlocks the crashing thread.
        let info = DIAG_INFO
            .get()
            .and_then(|lock| lock.try_lock().ok().map(|g| g.clone()))
            .unwrap_or_else(|| RuntimeDiagInfo {
                version: env!("CARGO_PKG_VERSION"),
                os_arch: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
                pid: std::process::id(),
                elevated: false,
                debug_mode: false,
                console_attached: false,
                log_level: "info".to_string(),
                env_filter_override: None,
                logs_dir: logs_dir(),
                log_file: log_file_path(),
                active_renderer: "unknown".to_string(),
                renderer_fallback_note: None,
                last_crash_file: None,
                exe_path: String::new(),
                work_dir: String::new(),
            });
        let report = format_panic_report(&info, thread_name, &location, &payload, &bt.to_string());

        let dir = logs_dir();
        let _ = fs::create_dir_all(&dir);
        let crash_path = dir.join(format!(
            "crash-{}.log",
            Local::now().format("%Y%m%d-%H%M%S")
        ));
        let wrote_crash = fs::write(&crash_path, &report).is_ok();

        if let Some(lock) = LOG_STATE.get() {
            if let Ok(mut g) = lock.try_lock() {
                if let Some(ref mut f) = g.file {
                    let _ = f.write_all(report.as_bytes());
                    let _ = f.flush();
                }
            }
        }
        if wrote_crash {
            if let Some(lock) = DIAG_INFO.get() {
                if let Ok(mut g) = lock.try_lock() {
                    g.last_crash_file = Some(crash_path.clone());
                }
            }
        }

        if ECHO_STDERR.load(Ordering::Relaxed) {
            let _ = write_stderr(report.as_bytes());
        } else {
            prev(panic_info);
        }

        if allow_dialog {
            let where_saved = if wrote_crash {
                crash_path.display().to_string()
            } else {
                info.log_file.display().to_string()
            };
            show_fatal_error_dialog(
                "RustyTrace — Unexpected Error",
                &format!(
                    "RustyTrace crashed unexpectedly:\n\
                     {payload}\n\
                     ({location})\n\n\
                     Crash log saved to:\n\
                     {where_saved}\n\n\
                     Tip: Run 'RustyTrace.exe --debug' for a live debug console."
                ),
            );
        }
    }));
}

fn format_panic_report(
    info: &RuntimeDiagInfo,
    thread_name: &str,
    location: &str,
    payload: &str,
    backtrace: &str,
) -> String {
    format!(
        "\n==================== RUSTYTRACE CRASH REPORT ====================\n\
         Timestamp: {}\n\
         Version:   v{} ({})\n\
         PID:       {} ({})\n\
         Renderer:  {}\n\
         Thread:    {}\n\
         Location:  {}\n\
         Message:   {}\n\n\
         Backtrace:\n{}\n\
         =================================================================\n",
        Local::now().format("%Y-%m-%d %H:%M:%S"),
        info.version,
        info.os_arch,
        info.pid,
        if info.elevated { "Admin" } else { "Standard" },
        info.active_renderer,
        thread_name,
        location,
        payload,
        backtrace
    )
}

/// Open the logs folder in the OS file manager (`explorer.exe`, `xdg-open`, or `open`).
pub fn open_logs_folder() -> io::Result<()> {
    let dir = logs_dir();
    fs::create_dir_all(&dir)?;
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(&dir).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(&dir).spawn()?;
    }
    Ok(())
}

/// Display a fatal native error message box on Windows GUI runs (or stderr on Unix).
pub fn show_fatal_error_dialog(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

        let to_wide = |s: &str| -> Vec<u16> {
            OsStr::new(s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let t = to_wide(title);
        let m = to_wide(message);
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR(m.as_ptr()),
                PCWSTR(t.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("{title}: {message}");
    }
}

fn push_line_into_ring(ring: &mut VecDeque<LogEntry>, raw_line: &str) {
    let clean = raw_line.trim_end_matches(['\r', '\n']);
    if clean.is_empty() {
        return;
    }
    if ring.len() >= RING_CAPACITY {
        ring.pop_front();
    }
    ring.push_back(LogEntry {
        seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        level: LogLevel::parse_from_line(clean),
        line: clean.to_string(),
    });
}

fn push_raw_bytes(bytes: &[u8]) {
    let Some(lock) = LOG_STATE.get() else {
        return;
    };
    let Ok(mut state) = lock.lock() else {
        return;
    };
    if let Some(ref mut f) = state.file {
        let _ = f.write_all(bytes);
        if bytes.contains(&b'\n') {
            let _ = f.flush();
        }
    }
    let chunk = String::from_utf8_lossy(bytes);
    state.partial_line.push_str(&chunk);
    while let Some(nl) = state.partial_line.find('\n') {
        let line: String = state.partial_line.drain(..=nl).collect();
        push_line_into_ring(&mut state.ring, &line);
    }
}

fn write_stderr(bytes: &[u8]) -> io::Result<()> {
    let mut err = io::stderr().lock();
    err.write_all(bytes)?;
    err.flush()
}

struct DiagMakeWriter;

struct DiagWriter;

impl<'a> MakeWriter<'a> for DiagMakeWriter {
    type Writer = DiagWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DiagWriter
    }
}

impl Write for DiagWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        push_raw_bytes(buf);
        if ECHO_STDERR.load(Ordering::Relaxed) {
            let _ = write_stderr(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(lock) = LOG_STATE.get() {
            if let Ok(mut g) = lock.lock() {
                if let Some(ref mut f) = g.file {
                    let _ = f.flush();
                }
            }
        }
        if ECHO_STDERR.load(Ordering::Relaxed) {
            let _ = io::stderr().flush();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_log_file_shifts_backups_and_caps_count() {
        let dir = std::env::temp_dir().join(format!("rustytrace_diag_rot_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let active = dir.join("rustytrace.log");

        // Small file does not rotate
        fs::write(&active, b"small").unwrap();
        rotate_log_if_needed(&active, 100, 2);
        assert!(active.exists());
        assert!(!dir.join("rustytrace.1.log").exists());

        // Oversized file rotates sequentially: active -> .1 -> .2 (dropping older)
        fs::write(&active, vec![b'a'; 120]).unwrap();
        rotate_log_if_needed(&active, 100, 2);
        assert!(!active.exists());
        assert_eq!(fs::read(dir.join("rustytrace.1.log")).unwrap().len(), 120);

        fs::write(&active, vec![b'b'; 130]).unwrap();
        rotate_log_if_needed(&active, 100, 2);
        assert_eq!(fs::read(dir.join("rustytrace.1.log")).unwrap().len(), 130);
        assert_eq!(fs::read(dir.join("rustytrace.2.log")).unwrap().len(), 120);

        fs::write(&active, vec![b'c'; 140]).unwrap();
        rotate_log_if_needed(&active, 100, 2);
        assert_eq!(fs::read(dir.join("rustytrace.1.log")).unwrap().len(), 140);
        assert_eq!(fs::read(dir.join("rustytrace.2.log")).unwrap().len(), 130);
        assert!(!dir.join("rustytrace.3.log").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_buffer_caps_capacity_and_parses_levels() {
        let mut ring = VecDeque::new();
        for i in 0..(RING_CAPACITY + 25) {
            push_line_into_ring(&mut ring, &format!("2026-12-06T02:00:00Z INFO line-{i}\n"));
        }
        assert_eq!(ring.len(), RING_CAPACITY);
        assert!(ring.front().unwrap().line.ends_with("line-25"));
        assert_eq!(
            LogLevel::parse_from_line("2026-12-06 ERROR boom"),
            LogLevel::Error
        );
        assert_eq!(
            LogLevel::parse_from_line("[PANIC] something failed"),
            LogLevel::Error
        );
        assert_eq!(
            LogLevel::parse_from_line("2026-12-06 WARN heads up"),
            LogLevel::Warn
        );
        assert_eq!(
            LogLevel::parse_from_line("2026-12-06 DEBUG detail"),
            LogLevel::Debug
        );
        assert_eq!(
            LogLevel::parse_from_line("2026-12-06 TRACE verb"),
            LogLevel::Trace
        );
    }

    #[test]
    fn normalize_and_filter_directive_scopes_noisy_crates() {
        assert_eq!(normalize_log_level("DEBUG"), "debug");
        assert_eq!(normalize_log_level("warning"), "warn");
        assert_eq!(normalize_log_level("unknown"), "info");
        let dbg = build_filter_directive("debug");
        assert!(dbg.contains("rustytrace=debug"));
        assert!(dbg.contains("wgpu_core=warn"));
        assert!(dbg.contains("naga=warn"));
        assert_eq!(build_filter_directive("error"), "error");
    }

    #[test]
    fn diagnostic_and_panic_reports_contain_metadata() {
        let info = RuntimeDiagInfo {
            version: "1.0.0",
            os_arch: "windows / x86_64".to_string(),
            pid: 4242,
            elevated: true,
            debug_mode: true,
            console_attached: true,
            log_level: "debug".to_string(),
            env_filter_override: None,
            logs_dir: PathBuf::from(r"C:\logs"),
            log_file: PathBuf::from(r"C:\logs\rustytrace.log"),
            active_renderer: "wgpu (Vulkan) — RX 9070 XT".to_string(),
            renderer_fallback_note: None,
            last_crash_file: None,
            exe_path: r"C:\Program Files\RustyTrace\rustytrace.exe".to_string(),
            work_dir: r"C:\Program Files\RustyTrace".to_string(),
        };
        let logs = vec![
            LogEntry {
                seq: 1,
                level: LogLevel::Info,
                line: "first line".to_string(),
            },
            LogEntry {
                seq: 2,
                level: LogLevel::Warn,
                line: "second line".to_string(),
            },
        ];
        let rep = format_diagnostic_report(&info, &logs, 1);
        assert!(rep.contains("wgpu (Vulkan) — RX 9070 XT"));
        assert!(rep.contains("4242 (Admin)"));
        assert!(!rep.contains("first line"));
        assert!(rep.contains("second line"));

        let crash = format_panic_report(&info, "main", "src/foo.rs:10:5", "boom", "bt-frame");
        assert!(crash.contains("RUSTYTRACE CRASH REPORT"));
        assert!(crash.contains("src/foo.rs:10:5"));
        assert!(crash.contains("boom"));
        assert!(crash.contains("bt-frame"));
    }
}
