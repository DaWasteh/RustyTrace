//! Ordered, delayed application autostart sequence (`startup_queue.json`) & async runner.
//!
//! Feature inspired by freak288 (`nextscript`): launch startup applications in a deterministic
//! order with configurable per-app time delays (`After Previous` sequential chaining or
//! `From Start` absolute offsets), optional OS startup entry adoption, and optional CPU
//! affinity / No-SMT application right after process spawn.

use crate::config::AppConfig;
use crate::core::affinity_rules::AffinityPreset;
use crate::platform::{self, StartupEntry};
use crate::tricorder::telemetry::CpuTopology;
use crate::types::current_timestamp_ms;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub const STARTUP_QUEUE_SCHEMA_VERSION: u32 = 1;
pub const MAX_ITEM_DELAY_SECS: u32 = 3600;
pub const MAX_INITIAL_DELAY_SECS: u32 = 600;

/// How per-item `delay_secs` values are scheduled when running the autostart sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelayMode {
    /// Chain strictly in list order `#1 -> #2 -> #3`: wait `item.delay_secs` after the previous
    /// enabled app starts before launching the next one.
    #[default]
    Sequential,
    /// Measure each item's `delay_secs` as an offset from the start of the queue (plus
    /// `initial_delay_secs`). Earlier offsets launch first; ties preserve list order.
    Absolute,
}

impl DelayMode {
    pub fn label(self) -> &'static str {
        match self {
            DelayMode::Sequential => "After Previous",
            DelayMode::Absolute => "From Start",
        }
    }

    pub fn short_hint(self) -> &'static str {
        match self {
            DelayMode::Sequential => "Waits each step's delay after the previous app launches",
            DelayMode::Absolute => "Launches each app at T + delay seconds from sequence start",
        }
    }
}

/// One entry in the ordered delayed startup sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupQueueItem {
    pub id: String,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: String,
    #[serde(default)]
    pub working_dir: String,
    /// Delay in seconds (`0..=3600`). Interpreted according to [`DelayMode`].
    #[serde(default)]
    pub delay_secs: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub run_elevated: bool,
    /// Optional CPU core affinity / No-SMT policy applied immediately after spawn.
    #[serde(default)]
    pub affinity: AffinityPreset,
    /// Original OS `StartupEntry::id` when adopted from the OS Startup Entries tab.
    #[serde(default)]
    pub source_startup_id: Option<String>,
}

fn default_true() -> bool {
    true
}

impl StartupQueueItem {
    /// Create a new user-defined sequence entry with a fresh UUID.
    pub fn new(name: impl Into<String>, command: impl Into<String>, delay_secs: u32) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            command: command.into(),
            args: String::new(),
            working_dir: String::new(),
            delay_secs: delay_secs.min(MAX_ITEM_DELAY_SECS),
            enabled: true,
            run_elevated: false,
            affinity: AffinityPreset::All,
            source_startup_id: None,
        }
    }

    /// Build a sequence entry by adopting an existing OS startup application entry.
    pub fn from_startup_entry(entry: &StartupEntry, delay_secs: u32) -> Self {
        let (exe, args) = platform::split_command_and_args(&entry.command);
        let cmd = if exe.is_empty() {
            entry.command.trim().to_string()
        } else {
            exe
        };
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: entry.name.trim().to_string(),
            command: cmd,
            args,
            working_dir: String::new(),
            delay_secs: delay_secs.min(MAX_ITEM_DELAY_SECS),
            enabled: true,
            run_elevated: false,
            affinity: AffinityPreset::All,
            source_startup_id: Some(entry.id.clone()),
        }
    }

    /// Combined display string (`command args`) for compact UI rows and tooltips.
    pub fn full_command_display(&self) -> String {
        let c = self.command.trim();
        let a = self.args.trim();
        if a.is_empty() {
            c.to_string()
        } else {
            format!("{c} {a}")
        }
    }

    pub fn sanitize(&mut self) {
        if self.id.trim().is_empty() {
            self.id = uuid::Uuid::new_v4().to_string();
        }
        self.name = self.name.trim().to_string();
        self.command = self.command.trim().to_string();
        self.args = self.args.trim().to_string();
        self.working_dir = self.working_dir.trim().to_string();
        self.delay_secs = self.delay_secs.min(MAX_ITEM_DELAY_SECS);
        if self.name.is_empty() && !self.command.is_empty() {
            self.name = Path::new(&self.command)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string();
        }
        if matches!(self.affinity, AffinityPreset::Custom { mask: 0 }) {
            self.affinity = AffinityPreset::All;
        }
    }
}

/// Persistent configuration for RustyTrace's delayed autostart launcher (`startup_queue.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupQueueConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// When true and RustyTrace is invoked with `--run-startup-queue` (automatically added when
    /// OS login autostart is registered), execute enabled items in sequence after startup.
    #[serde(default = "default_true")]
    pub auto_run_on_login: bool,
    /// Optional grace period before the first item's timer begins (`0..=600` seconds).
    #[serde(default)]
    pub initial_delay_secs: u32,
    #[serde(default)]
    pub delay_mode: DelayMode,
    #[serde(default)]
    pub items: Vec<StartupQueueItem>,
}

fn default_schema_version() -> u32 {
    STARTUP_QUEUE_SCHEMA_VERSION
}

impl Default for StartupQueueConfig {
    fn default() -> Self {
        Self {
            schema_version: STARTUP_QUEUE_SCHEMA_VERSION,
            auto_run_on_login: true,
            initial_delay_secs: 0,
            delay_mode: DelayMode::Sequential,
            items: Vec::new(),
        }
    }
}

impl StartupQueueConfig {
    pub fn default_path() -> PathBuf {
        AppConfig::config_dir().join("startup_queue.json")
    }

    pub fn load_default() -> Self {
        Self::load_from(&Self::default_path())
    }

    pub fn load_from(path: &Path) -> Self {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(mut cfg) = serde_json::from_str::<StartupQueueConfig>(&raw) {
                cfg.sanitize();
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save_default(&self) -> Result<(), String> {
        self.save_to(&Self::default_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let mut clean = self.clone();
        clean.sanitize();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
        }
        let json = serde_json::to_string_pretty(&clean)
            .map_err(|e| format!("Failed to serialize startup queue: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &json).is_ok() {
            if std::fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&tmp);
        }
        std::fs::write(path, json)
            .map_err(|e| format!("Failed to save '{}': {e}", path.display()))
    }

    pub fn sanitize(&mut self) {
        self.schema_version = STARTUP_QUEUE_SCHEMA_VERSION;
        self.initial_delay_secs = self.initial_delay_secs.min(MAX_INITIAL_DELAY_SECS);
        let mut seen = std::collections::HashSet::new();
        for item in &mut self.items {
            item.sanitize();
            while !seen.insert(item.id.clone()) {
                item.id = uuid::Uuid::new_v4().to_string();
            }
        }
    }

    pub fn move_up(&mut self, index: usize) -> bool {
        if index > 0 && index < self.items.len() {
            self.items.swap(index - 1, index);
            true
        } else {
            false
        }
    }

    pub fn move_down(&mut self, index: usize) -> bool {
        if index + 1 < self.items.len() {
            self.items.swap(index, index + 1);
            true
        } else {
            false
        }
    }

    pub fn enabled_count(&self) -> usize {
        self.items
            .iter()
            .filter(|it| it.enabled && !it.command.trim().is_empty())
            .count()
    }

    pub fn contains_source_id(&self, source_id: &str) -> bool {
        self.items
            .iter()
            .any(|it| it.source_startup_id.as_deref() == Some(source_id))
    }

    /// Compute the planned execution order and cumulative launch offset (seconds from `T=0`)
    /// for every enabled item with a non-empty command.
    pub fn execution_plan(&self) -> Vec<(usize, u32)> {
        let base = self.initial_delay_secs.min(MAX_INITIAL_DELAY_SECS);
        match self.delay_mode {
            DelayMode::Sequential => {
                let mut acc = base;
                let mut plan = Vec::new();
                for (idx, item) in self.items.iter().enumerate() {
                    if !item.enabled || item.command.trim().is_empty() {
                        continue;
                    }
                    acc = acc.saturating_add(item.delay_secs.min(MAX_ITEM_DELAY_SECS));
                    plan.push((idx, acc));
                }
                plan
            }
            DelayMode::Absolute => {
                let mut plan: Vec<(usize, u32)> = self
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| item.enabled && !item.command.trim().is_empty())
                    .map(|(idx, item)| {
                        (
                            idx,
                            base.saturating_add(item.delay_secs.min(MAX_ITEM_DELAY_SECS)),
                        )
                    })
                    .collect();
                plan.sort_by_key(|&(idx, offset)| (offset, idx));
                plan
            }
        }
    }

    /// Return planned `(item_id, offset_secs)` pairs in execution order.
    pub fn schedule_offsets(&self) -> Vec<(String, u32)> {
        self.execution_plan()
            .into_iter()
            .map(|(idx, off)| (self.items[idx].id.clone(), off))
            .collect()
    }

    /// Look up planned `T+offset` in seconds for a specific item ID (`None` if disabled/empty).
    pub fn item_offset_secs(&self, id: &str) -> Option<u32> {
        self.execution_plan()
            .into_iter()
            .find(|&(idx, _)| self.items[idx].id == id)
            .map(|(_, off)| off)
    }

    /// Total planned elapsed seconds until the last enabled app starts.
    pub fn total_duration_secs(&self) -> u32 {
        self.execution_plan()
            .into_iter()
            .map(|(_, off)| off)
            .max()
            .unwrap_or(0)
    }
}

/// Format seconds compactly (`0s`, `15s`, `1m 30s`, `2m`).
pub fn format_delay_secs(secs: u32) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{}m {:02}s", secs / 60, secs % 60)
    }
}

/// Live runtime state of one sequence item during or after execution.
#[derive(Debug, Clone, PartialEq)]
pub enum StartupItemRunStatus {
    Idle,
    Waiting {
        remaining_secs: f32,
        total_secs: u32,
    },
    Launching,
    Launched {
        pid: Option<u32>,
        elapsed_secs: f32,
        affinity_note: Option<String>,
    },
    Skipped,
    Failed {
        error: String,
    },
    Cancelled,
}

/// Immutable snapshot read by the egui UI thread without stalling.
#[derive(Debug, Clone, Default)]
pub struct StartupQueueRunSnapshot {
    pub running: bool,
    pub finished: bool,
    pub cancelled: bool,
    pub started_at_ms: u64,
    pub elapsed_secs: f32,
    pub total_planned_secs: u32,
    pub total_steps: usize,
    pub completed_steps: usize,
    pub launched_ok: usize,
    pub failed_count: usize,
    pub active_item_id: Option<String>,
    pub active_label: String,
    pub initial_wait_remaining: f32,
    pub statuses: HashMap<String, StartupItemRunStatus>,
}

/// Background runner orchestrating ordered, delayed application launches.
pub struct StartupQueueRunner {
    state: Arc<RwLock<StartupQueueRunSnapshot>>,
    cancel_flag: Arc<AtomicBool>,
    skip_wait_flag: Arc<AtomicBool>,
}

impl Default for StartupQueueRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupQueueRunner {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(StartupQueueRunSnapshot::default())),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            skip_wait_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn snapshot(&self) -> StartupQueueRunSnapshot {
        self.state
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn is_running(&self) -> bool {
        self.state.read().map(|g| g.running).unwrap_or(false)
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn skip_current_wait(&self) {
        self.skip_wait_flag.store(true, Ordering::SeqCst);
    }

    pub fn clear_status(&self) {
        if self.is_running() {
            return;
        }
        if let Ok(mut w) = self.state.write() {
            *w = StartupQueueRunSnapshot::default();
        }
    }

    /// Execute the enabled items in `cfg` asynchronously on a background thread.
    pub fn start_sequence(
        &self,
        mut cfg: StartupQueueConfig,
        topo: CpuTopology,
    ) -> Result<usize, String> {
        cfg.sanitize();
        let plan = cfg.execution_plan();
        if plan.is_empty() {
            return Err("No enabled applications in the delayed startup sequence.".to_string());
        }
        {
            let mut w = self
                .state
                .write()
                .map_err(|_| "Startup queue lock poisoned".to_string())?;
            if w.running {
                return Err("Delayed startup sequence is already running.".to_string());
            }
            let mut statuses = HashMap::new();
            for item in &cfg.items {
                if !item.enabled || item.command.trim().is_empty() {
                    statuses.insert(item.id.clone(), StartupItemRunStatus::Skipped);
                } else {
                    statuses.insert(item.id.clone(), StartupItemRunStatus::Idle);
                }
            }
            let total_planned_secs = cfg.total_duration_secs();
            *w = StartupQueueRunSnapshot {
                running: true,
                finished: false,
                cancelled: false,
                started_at_ms: current_timestamp_ms(),
                elapsed_secs: 0.0,
                total_planned_secs,
                total_steps: plan.len(),
                completed_steps: 0,
                launched_ok: 0,
                failed_count: 0,
                active_item_id: None,
                active_label: if cfg.initial_delay_secs > 0 {
                    format!("Initial grace wait ({}s)...", cfg.initial_delay_secs)
                } else {
                    "Starting sequence...".to_string()
                },
                initial_wait_remaining: cfg.initial_delay_secs as f32,
                statuses,
            };
        }

        self.cancel_flag.store(false, Ordering::SeqCst);
        self.skip_wait_flag.store(false, Ordering::SeqCst);

        let state = Arc::clone(&self.state);
        let cancel = Arc::clone(&self.cancel_flag);
        let skip = Arc::clone(&self.skip_wait_flag);
        let step_count = plan.len();

        std::thread::Builder::new()
            .name("rt-startup-seq".to_string())
            .spawn(move || {
                run_sequence_worker(cfg, plan, topo, state, cancel, skip);
            })
            .map_err(|e| {
                if let Ok(mut w) = self.state.write() {
                    w.running = false;
                    w.finished = true;
                }
                format!("Could not spawn startup sequence thread: {e}")
            })?;

        Ok(step_count)
    }

    /// Launch a single item immediately on a helper thread (for the "Test" button).
    pub fn launch_single_now(&self, mut item: StartupQueueItem, topo: CpuTopology) {
        item.sanitize();
        if item.command.is_empty() {
            return;
        }
        let state = Arc::clone(&self.state);
        if let Ok(mut w) = state.write() {
            w.statuses
                .insert(item.id.clone(), StartupItemRunStatus::Launching);
        }
        let _ = std::thread::Builder::new()
            .name("rt-startup-test".to_string())
            .spawn(move || {
                let res = launch_one_item(&item, &topo);
                if let Ok(mut w) = state.write() {
                    let st = match res {
                        Ok((pid, affinity_note)) => StartupItemRunStatus::Launched {
                            pid,
                            elapsed_secs: 0.0,
                            affinity_note,
                        },
                        Err(error) => StartupItemRunStatus::Failed { error },
                    };
                    w.statuses.insert(item.id, st);
                }
            });
    }
}

impl Drop for StartupQueueRunner {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }
}

fn launch_one_item(
    item: &StartupQueueItem,
    topo: &CpuTopology,
) -> Result<(Option<u32>, Option<String>), String> {
    let pid = platform::launch_process_with_options(
        &item.command,
        &item.args,
        &item.working_dir,
        item.run_elevated,
    )?;
    let affinity_note = if !item.affinity.is_default() {
        if let Some(p) = pid {
            let sys_mask = platform::get_process_affinity(p)
                .map(|(_, s)| s)
                .unwrap_or_else(|| topo.all_logical_mask());
            if let Some(mask) = item.affinity.resolve_mask(topo, sys_mask) {
                match platform::set_process_affinity(p, mask) {
                    Ok(()) => Some(format!("{} (0x{mask:X})", item.affinity.short_label(topo))),
                    Err(e) => {
                        tracing::warn!(
                            "[StartupQueue] Launched '{}' (PID {p}) but could not apply affinity: {e}",
                            item.name
                        );
                        Some("affinity skipped".to_string())
                    }
                }
            } else {
                None
            }
        } else {
            Some("PID unavailable".to_string())
        }
    } else {
        None
    };
    Ok((pid, affinity_note))
}

fn run_sequence_worker(
    cfg: StartupQueueConfig,
    plan: Vec<(usize, u32)>,
    topo: CpuTopology,
    state: Arc<RwLock<StartupQueueRunSnapshot>>,
    cancel: Arc<AtomicBool>,
    skip: Arc<AtomicBool>,
) {
    let started = Instant::now();
    tracing::info!(
        "[StartupQueue] Starting delayed sequence ({} step(s), mode={:?}, initial={}s, total={}s)",
        plan.len(),
        cfg.delay_mode,
        cfg.initial_delay_secs,
        cfg.total_duration_secs()
    );

    // Optional global initial grace delay before step #1.
    if cfg.initial_delay_secs > 0 {
        let wait_dur = Duration::from_secs(cfg.initial_delay_secs as u64);
        let step_start = Instant::now();
        skip.store(false, Ordering::SeqCst);
        while !cancel.load(Ordering::SeqCst) && !skip.load(Ordering::SeqCst) {
            let rem = wait_dur.saturating_sub(step_start.elapsed());
            if rem.is_zero() {
                break;
            }
            if let Ok(mut w) = state.write() {
                w.elapsed_secs = started.elapsed().as_secs_f32();
                w.initial_wait_remaining = rem.as_secs_f32();
                w.active_label = format!("Initial wait — {:.1}s remaining", rem.as_secs_f32());
            }
            std::thread::sleep(rem.min(Duration::from_millis(100)));
        }
        skip.store(false, Ordering::SeqCst);
        if let Ok(mut w) = state.write() {
            w.initial_wait_remaining = 0.0;
        }
    }

    let mut prev_offset_secs: u32 = cfg.initial_delay_secs;
    for (step_pos, &(item_idx, planned_offset)) in plan.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            mark_remaining_cancelled(&cfg, &plan[step_pos..], &state, started);
            return;
        }
        let item = &cfg.items[item_idx];
        let wait_secs = match cfg.delay_mode {
            DelayMode::Sequential => item.delay_secs,
            DelayMode::Absolute => planned_offset.saturating_sub(prev_offset_secs),
        };
        prev_offset_secs = planned_offset;

        if wait_secs > 0 {
            let wait_dur = Duration::from_secs(wait_secs as u64);
            let step_start = Instant::now();
            skip.store(false, Ordering::SeqCst);
            while !cancel.load(Ordering::SeqCst) && !skip.load(Ordering::SeqCst) {
                let rem = wait_dur.saturating_sub(step_start.elapsed());
                if rem.is_zero() {
                    break;
                }
                if let Ok(mut w) = state.write() {
                    w.elapsed_secs = started.elapsed().as_secs_f32();
                    w.active_item_id = Some(item.id.clone());
                    w.active_label = format!(
                        "Step {}/{}: {} — launching in {:.1}s",
                        step_pos + 1,
                        plan.len(),
                        item.name,
                        rem.as_secs_f32()
                    );
                    w.statuses.insert(
                        item.id.clone(),
                        StartupItemRunStatus::Waiting {
                            remaining_secs: rem.as_secs_f32(),
                            total_secs: wait_secs,
                        },
                    );
                }
                std::thread::sleep(rem.min(Duration::from_millis(100)));
            }
            skip.store(false, Ordering::SeqCst);
            if cancel.load(Ordering::SeqCst) {
                mark_remaining_cancelled(&cfg, &plan[step_pos..], &state, started);
                return;
            }
        }

        if let Ok(mut w) = state.write() {
            w.elapsed_secs = started.elapsed().as_secs_f32();
            w.active_item_id = Some(item.id.clone());
            w.active_label = format!("Step {}/{}: Launching {}...", step_pos + 1, plan.len(), item.name);
            w.statuses
                .insert(item.id.clone(), StartupItemRunStatus::Launching);
        }

        let res = launch_one_item(item, &topo);
        let elapsed_now = started.elapsed().as_secs_f32();
        if let Ok(mut w) = state.write() {
            w.elapsed_secs = elapsed_now;
            w.completed_steps = step_pos + 1;
            match res {
                Ok((pid, affinity_note)) => {
                    w.launched_ok += 1;
                    tracing::info!(
                        "[StartupQueue] Launched '{}' (PID {:?}, affinity={:?}) at +{:.1}s",
                        item.name,
                        pid,
                        affinity_note,
                        elapsed_now
                    );
                    w.statuses.insert(
                        item.id.clone(),
                        StartupItemRunStatus::Launched {
                            pid,
                            elapsed_secs: elapsed_now,
                            affinity_note,
                        },
                    );
                }
                Err(error) => {
                    w.failed_count += 1;
                    tracing::warn!("[StartupQueue] Failed to launch '{}': {}", item.name, error);
                    w.statuses
                        .insert(item.id.clone(), StartupItemRunStatus::Failed { error });
                }
            }
        }
    }

    if let Ok(mut w) = state.write() {
        w.running = false;
        w.finished = true;
        w.cancelled = false;
        w.elapsed_secs = started.elapsed().as_secs_f32();
        w.active_item_id = None;
        w.active_label = if w.failed_count == 0 {
            format!(
                "Sequence finished: {}/{} app(s) launched in {:.1}s",
                w.launched_ok, w.total_steps, w.elapsed_secs
            )
        } else {
            format!(
                "Sequence finished: {} launched, {} failed ({:.1}s)",
                w.launched_ok, w.failed_count, w.elapsed_secs
            )
        };
    }
}

fn mark_remaining_cancelled(
    cfg: &StartupQueueConfig,
    remaining: &[(usize, u32)],
    state: &Arc<RwLock<StartupQueueRunSnapshot>>,
    started: Instant,
) {
    tracing::info!(
        "[StartupQueue] Sequence cancelled with {} step(s) remaining",
        remaining.len()
    );
    if let Ok(mut w) = state.write() {
        for &(idx, _) in remaining {
            let id = &cfg.items[idx].id;
            w.statuses.insert(id.clone(), StartupItemRunStatus::Cancelled);
        }
        w.running = false;
        w.finished = true;
        w.cancelled = true;
        w.initial_wait_remaining = 0.0;
        w.elapsed_secs = started.elapsed().as_secs_f32();
        w.active_item_id = None;
        w.active_label = format!(
            "Sequence stopped ({} launched, {} cancelled)",
            w.launched_ok,
            remaining.len()
        );
    }
}
