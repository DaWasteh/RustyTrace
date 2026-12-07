//! Flight Recorder view: rewind and step through historical telemetry, multi-GPU
//! combined/separate timelines, per-GPU spike checks, and an optional local Documents archive.
use crate::config::AppConfig;
use crate::telemetry::flight_recorder::{
    compute_gpu_summaries, FlightArchiveManager, FlightArchiveSessionSummary, FlightFrame,
    FlightGpuPeakSummary, FlightRecorder, FlightSpikeLogEntry, SpikeKind,
};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::FlightGpuDisplayMode;
use crate::ui::charts::{
    badge_pill, draw_flight_gpu_strip_log, draw_flight_timeline_log, flight_gpu_color,
    format_bytes, format_rate, format_time_hms, graph_style_picker, section_heading, segmented_bar,
    time_axis_toggle,
};
use crate::ui::theme::{ensure_contrast, mono, prop, with_alpha, ThemePalette};
use eframe::egui;
use std::collections::HashMap;
use std::path::Path;

/// Filter controlling which frames `◀ Spike` / `Spike ▶` jump across.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpikeFilter {
    #[default]
    All,
    Cpu,
    Memory,
    NetOrDisk,
    AllGpus,
    Gpu(usize),
    Bookmarks,
}

impl SpikeFilter {
    fn label(self, gpu_names: &[(usize, String)]) -> String {
        match self {
            SpikeFilter::All => "All Events".to_string(),
            SpikeFilter::Cpu => "CPU Spikes".to_string(),
            SpikeFilter::Memory => "High RAM".to_string(),
            SpikeFilter::NetOrDisk => "Net / Disk".to_string(),
            SpikeFilter::AllGpus => "All GPUs".to_string(),
            SpikeFilter::Gpu(idx) => {
                if let Some((_, nm)) = gpu_names.iter().find(|(i, _)| *i == idx) {
                    let short: String = nm.chars().take(14).collect();
                    format!("GPU {idx}: {short}")
                } else {
                    format!("GPU {idx}")
                }
            }
            SpikeFilter::Bookmarks => "Bookmarks".to_string(),
        }
    }

    fn matches(self, f: &FlightFrame) -> bool {
        match self {
            SpikeFilter::All => f.has_any_event(),
            SpikeFilter::Cpu => f.spikes.contains(&SpikeKind::CpuSpike),
            SpikeFilter::Memory => f.spikes.contains(&SpikeKind::MemoryHigh),
            SpikeFilter::NetOrDisk => {
                f.spikes.contains(&SpikeKind::NetworkBurst)
                    || f.spikes.contains(&SpikeKind::ConnectionBurst)
                    || f.spikes.contains(&SpikeKind::DiskBurst)
            }
            SpikeFilter::AllGpus => {
                !f.gpu_spikes.is_empty() || f.spikes.contains(&SpikeKind::GpuSpike)
            }
            SpikeFilter::Gpu(idx) => {
                f.has_gpu_spike(idx)
                    || (idx == 0 && f.gpus.is_empty() && f.spikes.contains(&SpikeKind::GpuSpike))
            }
            SpikeFilter::Bookmarks => f.marker_note.is_some(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchiveTab {
    #[default]
    Sessions,
    SpikeEvents,
}

/// An archived session loaded for non-destructive offline inspection while the live
/// Flight Recorder ring buffer continues capturing in the background.
pub struct ArchivedSessionReplay {
    pub file_name: String,
    pub hostname: String,
    pub frames: std::sync::Arc<Vec<FlightFrame>>,
}

pub struct FlightRecorderViewState {
    pub follow_live: bool,
    pub selected_idx: usize,
    /// Pins paused replay to a specific `FlightFrame::seq` so rolling eviction never drifts the frame.
    pub selected_seq: Option<u64>,
    pub marker_input: String,
    pub status_msg: Option<String>,
    pub spike_filter: SpikeFilter,
    /// Per-GPU visibility map for `Combined` overlay mode (missing key defaults to `true`).
    pub gpu_visible: HashMap<usize, bool>,
    /// Archive browser panel state
    pub archive_panel_open: bool,
    pub archive_tab: ArchiveTab,
    pub archive_loaded_once: bool,
    pub archive_sessions: Vec<FlightArchiveSessionSummary>,
    pub archive_spike_events: Vec<FlightSpikeLogEntry>,
    pub archive_search: String,
    pub archive_event_filter: SpikeFilter,
    /// Active offline archived recording currently being inspected (if any).
    pub archived_replay: Option<ArchivedSessionReplay>,
}

impl Default for FlightRecorderViewState {
    fn default() -> Self {
        Self {
            follow_live: true,
            selected_idx: 0,
            selected_seq: None,
            marker_input: String::new(),
            status_msg: None,
            spike_filter: SpikeFilter::All,
            gpu_visible: HashMap::new(),
            archive_panel_open: false,
            archive_tab: ArchiveTab::Sessions,
            archive_loaded_once: false,
            archive_sessions: Vec::new(),
            archive_spike_events: Vec::new(),
            archive_search: String::new(),
            archive_event_filter: SpikeFilter::All,
            archived_replay: None,
        }
    }
}

impl FlightRecorderViewState {
    pub fn refresh_archive_cache(&mut self, archive_dir: &Path) {
        self.archive_sessions = FlightArchiveManager::list_sessions(archive_dir);
        self.archive_spike_events = FlightArchiveManager::load_spike_events(archive_dir, 400);
        self.archive_loaded_once = true;
    }

    fn load_archived_session(
        &mut self,
        archive_dir: &Path,
        file_name: &str,
        target_seq: Option<u64>,
    ) {
        match FlightArchiveManager::load_session(archive_dir, file_name) {
            Ok(rec) => {
                if rec.frames.is_empty() {
                    self.status_msg = Some(format!("Archived session {file_name} has 0 frames."));
                    return;
                }
                let target_idx = target_seq
                    .and_then(|seq| rec.frames.iter().position(|f| f.seq == seq))
                    .unwrap_or_else(|| rec.frames.len().saturating_sub(1));
                let pinned_seq = rec.frames.get(target_idx).map(|f| f.seq);
                let n = rec.frames.len();
                self.archived_replay = Some(ArchivedSessionReplay {
                    file_name: file_name.to_string(),
                    hostname: rec.hostname,
                    frames: std::sync::Arc::new(rec.frames),
                });
                self.follow_live = false;
                self.selected_idx = target_idx;
                self.selected_seq = pinned_seq;
                self.status_msg = Some(format!(
                    "Loaded archive {file_name} ({n} frames) — live capture continues in background"
                ));
            }
            Err(e) => {
                self.status_msg = Some(format!("Failed to load archive {file_name}: {e}"));
            }
        }
    }
}

fn format_datetime_short(epoch_ms: u64) -> String {
    use chrono::{Local, TimeZone};
    Local
        .timestamp_millis_opt(epoch_ms as i64)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "—".to_string())
}

fn format_duration_short(start_ms: u64, end_ms: u64) -> String {
    let secs = end_ms.saturating_sub(start_ms) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn matches_spike_log_filter(filter: SpikeFilter, ev: &FlightSpikeLogEntry) -> bool {
    match filter {
        SpikeFilter::All => true,
        SpikeFilter::Cpu => ev.spikes.contains(&SpikeKind::CpuSpike),
        SpikeFilter::Memory => ev.spikes.contains(&SpikeKind::MemoryHigh),
        SpikeFilter::NetOrDisk => {
            ev.spikes.contains(&SpikeKind::NetworkBurst)
                || ev.spikes.contains(&SpikeKind::ConnectionBurst)
                || ev.spikes.contains(&SpikeKind::DiskBurst)
        }
        SpikeFilter::AllGpus => {
            !ev.gpu_spikes.is_empty() || ev.spikes.contains(&SpikeKind::GpuSpike)
        }
        SpikeFilter::Gpu(idx) => ev.gpu_spikes.iter().any(|g| g.gpu_index == idx),
        SpikeFilter::Bookmarks => ev.marker_note.is_some(),
    }
}

pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut FlightRecorderViewState,
    config: &mut AppConfig,
) -> bool {
    let mut config_changed = false;
    let is_archived = state.archived_replay.is_some();

    // Resolve active frames slice via Arc clone so `state` remains freely mutable across closures.
    let live_frames = &snap.flight_frames;
    let archived_frames_arc: Option<std::sync::Arc<Vec<FlightFrame>>> = state
        .archived_replay
        .as_ref()
        .map(|ar| std::sync::Arc::clone(&ar.frames));
    let frames: &[FlightFrame] = match &archived_frames_arc {
        Some(ar) => ar.as_slice(),
        None => live_frames.as_slice(),
    };

    if frames.is_empty() {
        p.card_frame().show(ui, |ui| {
            ui.label("Buffering first Flight Recorder frames...");
        });
        return false;
    }

    if !is_archived && state.follow_live {
        state.selected_idx = frames.len() - 1;
        state.selected_seq = frames.last().map(|f| f.seq);
    } else if let Some(target_seq) = state.selected_seq {
        if let Some(pos) = frames.iter().position(|f| f.seq == target_seq) {
            state.selected_idx = pos;
        } else {
            state.selected_idx = 0;
            state.selected_seq = frames.first().map(|f| f.seq);
        }
    } else {
        state.selected_idx = state.selected_idx.min(frames.len() - 1);
        state.selected_seq = Some(frames[state.selected_idx].seq);
    }

    // Per-GPU summaries across the active frame sequence
    let gpu_summaries: Vec<FlightGpuPeakSummary> = compute_gpu_summaries(frames);
    let gpu_name_pairs: Vec<(usize, String)> = gpu_summaries
        .iter()
        .map(|g| (g.gpu_index, crate::tricorder::config::short_gpu_name(&g.gpu_name)))
        .collect();
    for (gi, _) in &gpu_name_pairs {
        state.gpu_visible.entry(*gi).or_insert(true);
    }
    // Reset per-GPU spike filter if that GPU isn't present in this recording
    if let SpikeFilter::Gpu(gi) = state.spike_filter {
        if !gpu_name_pairs.iter().any(|(idx, _)| *idx == gi) {
            state.spike_filter = SpikeFilter::All;
        }
    }

    let spike_indices: Vec<usize> = frames
        .iter()
        .enumerate()
        .filter(|(_, f)| state.spike_filter.matches(f))
        .map(|(i, _)| i)
        .collect();

    // Keyboard stepping (Left / Right / Space) when no text input is focused
    if !ui.ctx().wants_keyboard_input() {
        ui.input(|i| {
            let step = if i.modifiers.shift { 10 } else { 1 };
            if i.key_pressed(egui::Key::ArrowLeft) {
                state.follow_live = false;
                state.selected_idx = state.selected_idx.saturating_sub(step);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            } else if i.key_pressed(egui::Key::ArrowRight) {
                state.follow_live = false;
                state.selected_idx = (state.selected_idx + step).min(frames.len() - 1);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            } else if i.key_pressed(egui::Key::Space) && !is_archived {
                hub.send(HubCommand::SetFlightRecording(!snap.flight_recording));
            }
        });
    }

    let mut exit_archived_replay = false;
    let mut pending_load_archive: Option<(String, Option<u64>)> = None;
    let mut pending_delete_archive: Option<String> = None;

    // Archived Replay Banner (when inspecting a historical recording from Documents)
    if let Some(ref ar) = state.archived_replay {
        egui::Frame::none()
            .fill(with_alpha(p.amber, if p.is_light { 24 } else { 30 }))
            .stroke(egui::Stroke::new(1.0_f32, with_alpha(p.amber, 160)))
            .rounding(egui::Rounding::same(6.0))
            .inner_margin(egui::Margin::symmetric(10.0, 6.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    badge_pill(ui, "ARCHIVED REPLAY", p.amber);
                    ui.label(
                        egui::RichText::new(format!(
                            "{}  ({} frames · host: {} · {})",
                            ar.file_name,
                            ar.frames.len(),
                            ar.hostname,
                            format_datetime_short(ar.frames.first().map_or(0, |f| f.timestamp_ms)),
                        ))
                        .font(mono(10.5))
                        .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(
                                egui::RichText::new("Return to Live Buffer")
                                    .strong()
                                    .size(10.5),
                            )
                            .clicked()
                        {
                            exit_archived_replay = true;
                        }
                    });
                });
            });
        ui.add_space(5.0);
    }

    // ── Transport & Controls Card ───────────────────────────────────────────
    p.card_frame_compact().show(ui, |ui| {
        // Row 1: Recording transport + Spike stepping + Per-GPU spike filter + Export/Import/Clear
        ui.horizontal_wrapped(|ui| {
            let rec_lbl = if is_archived {
                "ARCHIVE"
            } else if snap.flight_recording {
                "● REC"
            } else {
                "‖ PAUSED"
            };
            badge_pill(
                ui,
                rec_lbl,
                if is_archived {
                    p.cyan
                } else if snap.flight_recording {
                    p.red
                } else {
                    p.amber
                },
            );
            if !is_archived
                && ui
                    .button(if snap.flight_recording {
                        "Pause"
                    } else {
                        "Resume"
                    })
                    .on_hover_text(if snap.flight_recording {
                        "Pause Flight Recorder ring buffer"
                    } else {
                        "Resume live Flight Recorder capture"
                    })
                    .clicked()
            {
                hub.send(HubCommand::SetFlightRecording(!snap.flight_recording));
            }
            ui.separator();

            if ui.small_button("◀◀ -10").clicked() {
                state.follow_live = false;
                state.selected_idx = state.selected_idx.saturating_sub(10);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            }
            if ui.small_button("◀ -1").clicked() {
                state.follow_live = false;
                state.selected_idx = state.selected_idx.saturating_sub(1);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            }
            if ui.small_button("+1 ▶").clicked() {
                state.follow_live = false;
                state.selected_idx = (state.selected_idx + 1).min(frames.len() - 1);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            }
            if ui.small_button("+10 ▶▶").clicked() {
                state.follow_live = false;
                state.selected_idx = (state.selected_idx + 10).min(frames.len() - 1);
                state.selected_seq = Some(frames[state.selected_idx].seq);
            }
            if !is_archived
                && ui
                    .selectable_label(state.follow_live, "Follow Live")
                    .clicked()
            {
                state.follow_live = true;
                state.selected_idx = frames.len() - 1;
                state.selected_seq = Some(frames[state.selected_idx].seq);
            }
            ui.separator();

            if ui
                .add_enabled(!spike_indices.is_empty(), egui::Button::new("◀ Spike"))
                .on_hover_text("Jump to previous matching spike/event")
                .clicked()
            {
                if let Some(&idx) = spike_indices.iter().rev().find(|&&i| i < state.selected_idx) {
                    state.follow_live = false;
                    state.selected_idx = idx;
                    state.selected_seq = Some(frames[state.selected_idx].seq);
                }
            }
            if ui
                .add_enabled(!spike_indices.is_empty(), egui::Button::new("Spike ▶"))
                .on_hover_text("Jump to next matching spike/event")
                .clicked()
            {
                if let Some(&idx) = spike_indices.iter().find(|&&i| i > state.selected_idx) {
                    state.follow_live = false;
                    state.selected_idx = idx;
                    state.selected_seq = Some(frames[state.selected_idx].seq);
                }
            }

            // Per-GPU & category spike filter dropdown
            let filter_lbl = state.spike_filter.label(&gpu_name_pairs);
            egui::ComboBox::from_id_salt("flight_spike_filter_cb")
                .selected_text(egui::RichText::new(&filter_lbl).size(10.5))
                .width(116.0)
                .show_ui(ui, |ui| {
                    ui.set_min_width(165.0);
                    ui.selectable_value(&mut state.spike_filter, SpikeFilter::All, "All Events");
                    ui.selectable_value(&mut state.spike_filter, SpikeFilter::Cpu, "CPU Spikes");
                    ui.selectable_value(&mut state.spike_filter, SpikeFilter::Memory, "High RAM");
                    ui.selectable_value(
                        &mut state.spike_filter,
                        SpikeFilter::NetOrDisk,
                        "Net / Disk Bursts",
                    );
                    ui.selectable_value(
                        &mut state.spike_filter,
                        SpikeFilter::Bookmarks,
                        "Bookmarks",
                    );
                    ui.separator();
                    ui.selectable_value(
                        &mut state.spike_filter,
                        SpikeFilter::AllGpus,
                        "All GPU Spikes",
                    );
                    for (gi, gname) in &gpu_name_pairs {
                        ui.selectable_value(
                            &mut state.spike_filter,
                            SpikeFilter::Gpu(*gi),
                            format!("GPU {gi}: {gname}"),
                        );
                    }
                })
                .response
                .on_hover_text("Filter spike stepping by category or individual GPU");

            badge_pill(
                ui,
                &format!("{} matches", spike_indices.len()),
                if spike_indices.is_empty() {
                    p.text_dim
                } else {
                    p.amber
                },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !is_archived && ui.small_button("Clear").clicked() {
                    hub.send(HubCommand::ClearFlightRecorder);
                    state.selected_idx = 0;
                    state.follow_live = true;
                }
                if ui
                    .small_button("Import")
                    .on_hover_text("Load a saved .rtflight.json recording for offline replay")
                    .clicked()
                {
                    if let Some(path) = crate::platform::pick_open_file(
                        "Import Flight Recorder Snapshot",
                        "Flight Recordings (*.json)\0*.json\0All Files (*.*)\0*.*\0\0",
                    ) {
                        match FlightRecorder::import_from_file(Path::new(&path)) {
                            Ok(rec) => {
                                let n = rec.frames.len();
                                state.follow_live = false;
                                state.selected_idx = n.saturating_sub(1);
                                state.selected_seq = rec.frames.last().map(|f| f.seq);
                                state.archived_replay = Some(ArchivedSessionReplay {
                                    file_name: Path::new(&path)
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or(&path)
                                        .to_string(),
                                    hostname: rec.hostname.clone(),
                                    frames: std::sync::Arc::new(rec.frames),
                                });
                                state.status_msg = Some(format!(
                                    "Loaded {n} frame(s) from {path} (host: {})",
                                    rec.hostname
                                ));
                            }
                            Err(e) => {
                                state.status_msg = Some(format!("Import failed: {e}"));
                            }
                        }
                    }
                }
                if ui
                    .small_button("Export")
                    .on_hover_text("Export current timeline as .rtflight.json")
                    .clicked()
                {
                    let mut path = dirs::download_dir()
                        .or_else(dirs::home_dir)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    path.push(format!(
                        "rustytrace_flight_{}.rtflight.json",
                        chrono::Local::now().format("%Y%m%d_%H%M%S")
                    ));
                    let host = state
                        .archived_replay
                        .as_ref()
                        .map(|a| a.hostname.as_str())
                        .unwrap_or(&snap.hardware.hostname);
                    match FlightRecorder::export_to_file(frames, &path, host) {
                        Ok(()) => {
                            state.status_msg = Some(format!("Exported: {}", path.display()))
                        }
                        Err(e) => state.status_msg = Some(format!("Export failed: {e}")),
                    }
                }
            });
        });

        ui.add_space(5.0);

        // Row 2: GPU display mode (Combined / Separate) + per-GPU overlay toggle chips
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("GPUs:").font(mono(10.0)).color(p.text_muted));
            for &mode in FlightGpuDisplayMode::ALL {
                if ui
                    .selectable_label(config.flight_gpu_display_mode == mode, mode.label())
                    .on_hover_text(mode.description())
                    .clicked()
                    && config.flight_gpu_display_mode != mode
                {
                    config.flight_gpu_display_mode = mode;
                    config_changed = true;
                }
            }

            // Per-GPU visibility chips when in Combined mode
            if config.flight_gpu_display_mode == FlightGpuDisplayMode::Combined
                && !gpu_name_pairs.is_empty()
            {
                ui.separator();
                for (gi, gname) in &gpu_name_pairs {
                    let gcol = flight_gpu_color(p, *gi);
                    let vis = state.gpu_visible.get(gi).copied().unwrap_or(true);
                    let short: String = gname.chars().take(18).collect();
                    let label = format!("● G{gi} {short}");
                    let txt = egui::RichText::new(label)
                        .font(mono(9.8))
                        .color(if vis {
                            ensure_contrast(gcol, p.card, 4.5)
                        } else {
                            p.text_dim
                        });
                    if ui
                        .selectable_label(vis, txt)
                        .on_hover_text(format!(
                            "Toggle GPU {gi} ({gname}) curve on the combined timeline"
                        ))
                        .clicked()
                    {
                        state.gpu_visible.insert(*gi, !vis);
                    }
                }
            }
        });

        ui.add_space(4.0);

        // Row 3: Local Documents Archive + Bookmark marker + Frame counter / Log-Lin / Graph style
        ui.horizontal_wrapped(|ui| {
            // Optional local Documents Archive toggle & browser button
            let arch_on = config.flight_archive_enabled;
            let arch_btn_txt = if arch_on { "Archive: ON" } else { "Archive: OFF" };
            let arch_col = if arch_on { p.green } else { p.text_muted };
            if ui
                .selectable_label(
                    arch_on,
                    egui::RichText::new(arch_btn_txt)
                        .font(mono(10.0))
                        .strong()
                        .color(ensure_contrast(arch_col, p.card, 4.5)),
                )
                .on_hover_text(format!(
                    "Opt-in local archive in Documents:\n{}\nAutomatically saves sessions & spike events for later debugging.",
                    snap.flight_archive.archive_dir.display()
                ))
                .clicked()
            {
                config.flight_archive_enabled = !arch_on;
                config_changed = true;
                hub.send(HubCommand::SetFlightArchiveEnabled {
                    enabled: config.flight_archive_enabled,
                    max_days: config.flight_archive_max_days,
                    max_mb: config.flight_archive_max_mb,
                });
            }

            if !is_archived
                && ui
                    .small_button("Save Now")
                    .on_hover_text("Archive the current Flight Recorder buffer to Documents immediately")
                    .clicked()
            {
                hub.send(HubCommand::SaveFlightArchiveNow);
                state.archive_loaded_once = false;
            }

            let sess_cnt = if state.archive_loaded_once {
                state.archive_sessions.len()
            } else {
                snap.flight_archive.session_count
            };
            let browser_lbl = if sess_cnt > 0 {
                format!("Archive ({sess_cnt})")
            } else {
                "Archive".to_string()
            };
            if ui
                .selectable_label(state.archive_panel_open, browser_lbl)
                .on_hover_text("Browse archived sessions & past spike events stored in Documents")
                .clicked()
            {
                state.archive_panel_open = !state.archive_panel_open;
                if state.archive_panel_open {
                    state.refresh_archive_cache(&snap.flight_archive.archive_dir);
                }
            }

            ui.separator();

            // Bookmark marker input
            if !is_archived {
                ui.add(
                    egui::TextEdit::singleline(&mut state.marker_input)
                        .hint_text("Bookmark note...")
                        .desired_width(145.0),
                );
                if ui
                    .small_button("Drop Marker")
                    .on_hover_text("Bookmark the newest frame in the Flight Recorder timeline")
                    .clicked()
                {
                    let note = std::mem::take(&mut state.marker_input);
                    hub.send(HubCommand::DropFlightMarker(note));
                }
            }

            // Place frame counter + Lin/Log + style picker right-aligned only when plenty of width remains
            if ui.available_width() >= 230.0 {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if graph_style_picker(
                        ui,
                        "flight_graph_style_cb",
                        &mut config.flight_graph_style,
                        crate::types::GraphStyle::TmogOscilloscope,
                        86.0,
                    ) {
                        config_changed = true;
                    }
                    if time_axis_toggle(ui, &mut config.time_axis_mode) {
                        config_changed = true;
                    }
                    ui.label(
                        egui::RichText::new(format!("{}/{}", state.selected_idx + 1, frames.len()))
                            .font(mono(10.0))
                            .color(p.text_muted),
                    )
                    .on_hover_text(format!(
                        "Frame {} of {} (ring capacity: {} frames)\nKeys: ←/→ step (Shift ±10) · Space pause",
                        state.selected_idx + 1,
                        frames.len(),
                        snap.flight_capacity
                    ));
                });
            } else {
                ui.separator();
                if time_axis_toggle(ui, &mut config.time_axis_mode) {
                    config_changed = true;
                }
                if graph_style_picker(
                    ui,
                    "flight_graph_style_cb",
                    &mut config.flight_graph_style,
                    crate::types::GraphStyle::TmogOscilloscope,
                    86.0,
                ) {
                    config_changed = true;
                }
                ui.label(
                    egui::RichText::new(format!("{}/{}", state.selected_idx + 1, frames.len()))
                        .font(mono(10.0))
                        .color(p.text_muted),
                );
            }
        });

        if let Some(ref msg) = state.status_msg {
            ui.add_space(2.0);
            ui.label(egui::RichText::new(msg).font(mono(10.0)).color(p.green));
        }
        if let Some(ref err) = snap.flight_archive.last_error {
            ui.add_space(2.0);
            ui.label(egui::RichText::new(err).font(mono(10.0)).color(p.red));
        }
    });

    ui.add_space(6.0);

    // ── Scrollable Body (Timeline, Per-GPU Strips/Checks, Archive Browser, Frame Details) ──
    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Main Timeline Card
        let gpu_list_for_timeline: Vec<(usize, String, bool)> = gpu_name_pairs
            .iter()
            .map(|(gi, nm)| (*gi, nm.clone(), state.gpu_visible.get(gi).copied().unwrap_or(true)))
            .collect();
        let main_h = if config.flight_gpu_display_mode == FlightGpuDisplayMode::Separate
            && !gpu_summaries.is_empty()
        {
            145.0
        } else {
            178.0
        };
        p.card_frame().show(ui, |ui| {
            if draw_flight_timeline_log(
                ui,
                p,
                frames,
                &mut state.selected_idx,
                main_h,
                config.flight_graph_style,
                config.time_axis_mode,
                config.flight_gpu_display_mode,
                &gpu_list_for_timeline,
            ) {
                state.follow_live = false;
                state.selected_seq = frames.get(state.selected_idx).map(|f| f.seq);
            }
        });

        // 2. Per-GPU Display & Spike Checks (Separate synchronized strips OR Combined summary strip)
        if !gpu_summaries.is_empty() {
            ui.add_space(6.0);
            match config.flight_gpu_display_mode {
                FlightGpuDisplayMode::Separate => {
                    for gsum in &gpu_summaries {
                        let gi = gsum.gpu_index;
                        let gcol = flight_gpu_color(p, gi);
                        let g_spikes: Vec<usize> = frames
                            .iter()
                            .enumerate()
                            .filter(|(_, f)| {
                                f.has_gpu_spike(gi)
                                    || (gi == 0
                                        && f.gpus.is_empty()
                                        && f.spikes.contains(&SpikeKind::GpuSpike))
                            })
                            .map(|(i, _)| i)
                            .collect();
                        let cur_g = frames[state.selected_idx].gpu_by_index(gi);

                        p.card_frame_compact().show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge_pill(ui, &format!("GPU {gi}"), gcol);
                                ui.label(
                                    egui::RichText::new(&gsum.gpu_name)
                                        .font(prop(12.0))
                                        .strong()
                                        .color(p.text),
                                );
                                if let Some(g) = cur_g {
                                    if let Some(u) = g.utilization_pct {
                                        badge_pill(
                                            ui,
                                            &format!("Util {u:.0}%"),
                                            p.heat_color(u),
                                        );
                                    }
                                    if let Some(vp) = g.vram_pct() {
                                        badge_pill(
                                            ui,
                                            &format!(
                                                "VRAM {:.0}% ({}/{})",
                                                vp,
                                                format_bytes(g.vram_used_bytes),
                                                format_bytes(g.vram_total_bytes)
                                            ),
                                            if vp >= 92.0 { p.red } else { p.purple },
                                        );
                                    }
                                    if let Some(tc) = g.temperature_c {
                                        badge_pill(ui, &format!("{tc:.0}°C"), p.amber);
                                    }
                                    // Compact engine telemetry when available
                                    let mut eng = Vec::new();
                                    if let Some(v) = g.engine_3d_pct {
                                        eng.push(format!("3D {v:.0}%"));
                                    }
                                    if let Some(v) = g.engine_compute_pct {
                                        eng.push(format!("Cmp {v:.0}%"));
                                    }
                                    if let Some(v) = g.engine_copy_pct {
                                        eng.push(format!("Cp {v:.0}%"));
                                    }
                                    if let Some(v) = g.engine_video_pct {
                                        eng.push(format!("Vid {v:.0}%"));
                                    }
                                    if !eng.is_empty() {
                                        ui.label(
                                            egui::RichText::new(eng.join(" · "))
                                                .font(mono(9.5))
                                                .color(p.text_dim),
                                        );
                                    }
                                }

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_enabled(
                                                !g_spikes.is_empty(),
                                                egui::Button::new("Spike ▶").small(),
                                            )
                                            .on_hover_text(format!(
                                                "Jump to next spike on GPU {gi}"
                                            ))
                                            .clicked()
                                        {
                                            if let Some(&idx) = g_spikes
                                                .iter()
                                                .find(|&&i| i > state.selected_idx)
                                                .or_else(|| g_spikes.first())
                                            {
                                                state.follow_live = false;
                                                state.selected_idx = idx;
                                                state.selected_seq =
                                                    Some(frames[state.selected_idx].seq);
                                            }
                                        }
                                        if ui
                                            .add_enabled(
                                                !g_spikes.is_empty(),
                                                egui::Button::new("◀ Spike").small(),
                                            )
                                            .on_hover_text(format!(
                                                "Jump to previous spike on GPU {gi}"
                                            ))
                                            .clicked()
                                        {
                                            if let Some(&idx) = g_spikes
                                                .iter()
                                                .rev()
                                                .find(|&&i| i < state.selected_idx)
                                                .or_else(|| g_spikes.last())
                                            {
                                                state.follow_live = false;
                                                state.selected_idx = idx;
                                                state.selected_seq =
                                                    Some(frames[state.selected_idx].seq);
                                            }
                                        }
                                        if ui
                                            .small_button(format!(
                                                "Peak {:.0}%",
                                                gsum.peak_util_pct
                                            ))
                                            .on_hover_text(format!(
                                                "Jump to highest load frame on GPU {gi} (avg {:.1}%)",
                                                gsum.avg_util_pct
                                            ))
                                            .clicked()
                                        {
                                            state.follow_live = false;
                                            state.selected_idx =
                                                gsum.peak_frame_idx.min(frames.len() - 1);
                                            state.selected_seq =
                                                Some(frames[state.selected_idx].seq);
                                        }
                                        let sp_lbl = if gsum.vram_spike_count > 0 {
                                            format!(
                                                "{} spikes ({} load · {} VRAM)",
                                                gsum.spike_count,
                                                gsum.load_spike_count,
                                                gsum.vram_spike_count
                                            )
                                        } else {
                                            format!("{} spikes", gsum.spike_count)
                                        };
                                        badge_pill(
                                            ui,
                                            &sp_lbl,
                                            if gsum.spike_count > 0 {
                                                p.red
                                            } else {
                                                p.text_dim
                                            },
                                        );
                                    },
                                );
                            });

                            ui.add_space(4.0);
                            if draw_flight_gpu_strip_log(
                                ui,
                                p,
                                frames,
                                gi,
                                &mut state.selected_idx,
                                92.0,
                                config.flight_graph_style,
                                config.time_axis_mode,
                                snap.flight_gpu_spike_threshold,
                            ) {
                                state.follow_live = false;
                                state.selected_seq =
                                    frames.get(state.selected_idx).map(|f| f.seq);
                            }
                        });
                        ui.add_space(5.0);
                    }
                }
                FlightGpuDisplayMode::Combined => {
                    // Compact side-by-side Per-GPU Peak & Spike Check cards
                    let cols_n = gpu_summaries.len().clamp(1, 3);
                    ui.columns(cols_n, |cols| {
                        for (i, gsum) in gpu_summaries.iter().enumerate() {
                            let col_ui = &mut cols[i % cols_n];
                            let gi = gsum.gpu_index;
                            let gcol = flight_gpu_color(p, gi);
                            let g_spikes: Vec<usize> = frames
                                .iter()
                                .enumerate()
                                .filter(|(_, f)| {
                                    f.has_gpu_spike(gi)
                                        || (gi == 0
                                            && f.gpus.is_empty()
                                            && f.spikes.contains(&SpikeKind::GpuSpike))
                                })
                                .map(|(idx, _)| idx)
                                .collect();
                            let cur_g = frames[state.selected_idx].gpu_by_index(gi);

                            p.card_frame_compact().show(col_ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    badge_pill(ui, &format!("GPU {gi}"), gcol);
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(
                                                crate::tricorder::config::short_gpu_name(
                                                    &gsum.gpu_name,
                                                ),
                                            )
                                            .strong()
                                            .size(11.5)
                                            .color(p.text),
                                        )
                                        .truncate(),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            badge_pill(
                                                ui,
                                                &format!("{} spikes", gsum.spike_count),
                                                if gsum.spike_count > 0 {
                                                    p.red
                                                } else {
                                                    p.text_dim
                                                },
                                            );
                                        },
                                    );
                                });
                                ui.add_space(3.0);
                                let util_now = cur_g
                                    .and_then(|g| g.utilization_pct)
                                    .or_else(|| {
                                        if gi == 0 && frames[state.selected_idx].gpus.is_empty() {
                                            frames[state.selected_idx].top_gpu_pct
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0.0);
                                segmented_bar(
                                    ui,
                                    p,
                                    16.0,
                                    (util_now / 100.0).clamp(0.0, 1.0),
                                    with_alpha(gcol, 170),
                                    &format!("Load {util_now:.0}%"),
                                    &format!(
                                        "Peak {:.0}% · Avg {:.0}%",
                                        gsum.peak_util_pct, gsum.avg_util_pct
                                    ),
                                );
                                if let Some(g) = cur_g {
                                    if let Some(vp) = g.vram_pct() {
                                        ui.add_space(2.0);
                                        segmented_bar(
                                            ui,
                                            p,
                                            14.0,
                                            (vp / 100.0).clamp(0.0, 1.0),
                                            with_alpha(
                                                if vp >= 92.0 { p.red } else { p.purple },
                                                155,
                                            ),
                                            &format!("VRAM {vp:.0}%"),
                                            &format!(
                                                "{} / {}",
                                                format_bytes(g.vram_used_bytes),
                                                format_bytes(g.vram_total_bytes)
                                            ),
                                        );
                                    }
                                }
                                ui.add_space(3.0);
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .small_button(format!("Jump Peak {:.0}%", gsum.peak_util_pct))
                                        .clicked()
                                    {
                                        state.follow_live = false;
                                        state.selected_idx =
                                            gsum.peak_frame_idx.min(frames.len() - 1);
                                        state.selected_seq =
                                            Some(frames[state.selected_idx].seq);
                                    }
                                    if ui
                                        .add_enabled(
                                            !g_spikes.is_empty(),
                                            egui::Button::new("◀ Spike").small(),
                                        )
                                        .clicked()
                                    {
                                        if let Some(&idx) = g_spikes
                                            .iter()
                                            .rev()
                                            .find(|&&k| k < state.selected_idx)
                                            .or_else(|| g_spikes.last())
                                        {
                                            state.follow_live = false;
                                            state.selected_idx = idx;
                                            state.selected_seq =
                                                Some(frames[state.selected_idx].seq);
                                        }
                                    }
                                    if ui
                                        .add_enabled(
                                            !g_spikes.is_empty(),
                                            egui::Button::new("Spike ▶").small(),
                                        )
                                        .clicked()
                                    {
                                        if let Some(&idx) = g_spikes
                                            .iter()
                                            .find(|&&k| k > state.selected_idx)
                                            .or_else(|| g_spikes.first())
                                        {
                                            state.follow_live = false;
                                            state.selected_idx = idx;
                                            state.selected_seq =
                                                Some(frames[state.selected_idx].seq);
                                        }
                                    }
                                });
                            });
                        }
                    });
                }
            }
        } else if config.flight_gpu_display_mode == FlightGpuDisplayMode::Separate {
            ui.add_space(5.0);
            p.card_frame_compact().show(ui, |ui| {
                ui.label(
                    egui::RichText::new("No GPU telemetry recorded in this timeline yet.")
                        .font(mono(10.0))
                        .color(p.text_dim),
                );
            });
        }

        // 3. Optional Collapsible Local Archive & Spike History Browser
        if state.archive_panel_open {
            if !state.archive_loaded_once {
                state.refresh_archive_cache(&snap.flight_archive.archive_dir);
            }
            ui.add_space(6.0);
            p.card_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    section_heading(
                        ui,
                        p,
                        "Local Flight Recorder Archive",
                        Some("Documents folder · past sessions & spike debugging log"),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            state.archive_panel_open = false;
                        }
                        if ui
                            .small_button("Open Folder")
                            .on_hover_text("Open the local archive directory in your OS file manager")
                            .clicked()
                        {
                            if let Err(e) = crate::platform::open_folder_in_file_manager(
                                &snap.flight_archive.archive_dir,
                            ) {
                                state.status_msg = Some(e);
                            }
                        }
                        if ui.small_button("Refresh").clicked() {
                            state.refresh_archive_cache(&snap.flight_archive.archive_dir);
                        }
                        if !is_archived && ui.small_button("Archive Buffer Now").clicked() {
                            hub.send(HubCommand::SaveFlightArchiveNow);
                            state.archive_loaded_once = false;
                        }
                    });
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut config.flight_archive_enabled,
                            "Auto-archive sessions & spike events to Documents",
                        )
                        .changed()
                    {
                        config_changed = true;
                        hub.send(HubCommand::SetFlightArchiveEnabled {
                            enabled: config.flight_archive_enabled,
                            max_days: config.flight_archive_max_days,
                            max_mb: config.flight_archive_max_mb,
                        });
                    }
                    ui.separator();
                    ui.label(
                        egui::RichText::new(format!(
                            "Folder: {}",
                            snap.flight_archive.archive_dir.display()
                        ))
                        .font(mono(9.5))
                        .color(p.text_dim),
                    );
                    let total_used: u64 = state
                        .archive_sessions
                        .iter()
                        .map(|s| s.file_size_bytes)
                        .sum();
                    badge_pill(
                        ui,
                        &format!(
                            "{} sessions · {} / {} MB · {}d",
                            state.archive_sessions.len(),
                            format_bytes(total_used),
                            config.flight_archive_max_mb,
                            config.flight_archive_max_days
                        ),
                        p.accent,
                    );
                });

                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_label(
                            state.archive_tab == ArchiveTab::Sessions,
                            format!("Sessions ({})", state.archive_sessions.len()),
                        )
                        .clicked()
                    {
                        state.archive_tab = ArchiveTab::Sessions;
                    }
                    if ui
                        .selectable_label(
                            state.archive_tab == ArchiveTab::SpikeEvents,
                            format!("Spike Events ({})", state.archive_spike_events.len()),
                        )
                        .clicked()
                    {
                        state.archive_tab = ArchiveTab::SpikeEvents;
                    }
                    if state.archive_tab == ArchiveTab::SpikeEvents {
                        ui.separator();
                        let ev_lbl = state.archive_event_filter.label(&gpu_name_pairs);
                        egui::ComboBox::from_id_salt("flight_archive_ev_filter")
                            .selected_text(egui::RichText::new(&ev_lbl).size(10.0))
                            .width(112.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::All,
                                    "All Events",
                                );
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::Cpu,
                                    "CPU Spikes",
                                );
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::Memory,
                                    "High RAM",
                                );
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::NetOrDisk,
                                    "Net / Disk",
                                );
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::AllGpus,
                                    "All GPU Spikes",
                                );
                                for (gi, gname) in &gpu_name_pairs {
                                    ui.selectable_value(
                                        &mut state.archive_event_filter,
                                        SpikeFilter::Gpu(*gi),
                                        format!("GPU {gi}: {gname}"),
                                    );
                                }
                                ui.selectable_value(
                                    &mut state.archive_event_filter,
                                    SpikeFilter::Bookmarks,
                                    "Bookmarks",
                                );
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut state.archive_search)
                                .hint_text("Filter process / GPU / note...")
                                .desired_width(170.0),
                        );
                    }
                });
                ui.separator();

                match state.archive_tab {
                    ArchiveTab::Sessions => {
                        if state.archive_sessions.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "No archived sessions saved yet. Enable Auto-archive above or click 'Archive Buffer Now' to store the current recording in Documents.",
                                )
                                .color(p.text_dim),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("flight_archive_sessions_scroll")
                                .max_height(210.0)
                                .show(ui, |ui| {
                                    for s in &state.archive_sessions {
                                        let is_active_file = snap
                                            .flight_archive
                                            .active_session_file
                                            .as_deref()
                                            == Some(s.file_name.as_str());
                                        egui::Frame::none()
                                            .fill(p.row_base)
                                            .stroke(egui::Stroke::new(1.0_f32, p.border))
                                            .rounding(egui::Rounding::same(5.0))
                                            .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                                            .show(ui, |ui| {
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.label(
                                                        egui::RichText::new(format_datetime_short(
                                                            s.started_ms,
                                                        ))
                                                        .font(mono(10.0))
                                                        .strong()
                                                        .color(p.text),
                                                    );
                                                    if is_active_file {
                                                        badge_pill(ui, "ACTIVE", p.green);
                                                    }
                                                    badge_pill(
                                                        ui,
                                                        &format!(
                                                            "{} · {}f",
                                                            format_duration_short(
                                                                s.started_ms,
                                                                s.ended_ms
                                                            ),
                                                            s.frame_count
                                                        ),
                                                        p.accent,
                                                    );
                                                    badge_pill(
                                                        ui,
                                                        &format!("CPU Pk {:.0}%", s.peak_cpu_pct),
                                                        p.heat_color(s.peak_cpu_pct),
                                                    );
                                                    for gp in &s.gpu_peaks {
                                                        badge_pill(
                                                            ui,
                                                            &format!(
                                                                "G{} Pk {:.0}% ({}sp)",
                                                                gp.gpu_index,
                                                                gp.peak_util_pct,
                                                                gp.spike_count
                                                            ),
                                                            flight_gpu_color(p, gp.gpu_index),
                                                        );
                                                    }
                                                    badge_pill(
                                                        ui,
                                                        &format!("{} spikes", s.spike_count),
                                                        if s.spike_count > 0 {
                                                            p.red
                                                        } else {
                                                            p.text_dim
                                                        },
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(format_bytes(
                                                            s.file_size_bytes,
                                                        ))
                                                        .font(mono(9.5))
                                                        .color(p.text_dim),
                                                    );
                                                    ui.with_layout(
                                                        egui::Layout::right_to_left(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            if !is_active_file
                                                                && ui
                                                                    .small_button("Delete")
                                                                    .clicked()
                                                            {
                                                                pending_delete_archive =
                                                                    Some(s.file_name.clone());
                                                            }
                                                            if ui
                                                                .small_button("Load Replay")
                                                                .clicked()
                                                            {
                                                                pending_load_archive =
                                                                    Some((s.file_name.clone(), None));
                                                            }
                                                        },
                                                    );
                                                });
                                            });
                                        ui.add_space(3.0);
                                    }
                                });
                        }
                    }
                    ArchiveTab::SpikeEvents => {
                        let q = state.archive_search.trim().to_ascii_lowercase();
                        let filtered: Vec<&FlightSpikeLogEntry> = state
                            .archive_spike_events
                            .iter()
                            .filter(|ev| matches_spike_log_filter(state.archive_event_filter, ev))
                            .filter(|ev| {
                                if q.is_empty() {
                                    return true;
                                }
                                ev.top_cpu_process
                                    .as_deref()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                                    || ev
                                        .marker_note
                                        .as_deref()
                                        .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                                    || ev.session_file.to_ascii_lowercase().contains(&q)
                                    || ev.gpu_spikes.iter().any(|g| {
                                        g.gpu_name.to_ascii_lowercase().contains(&q)
                                            || g.badge_label().to_ascii_lowercase().contains(&q)
                                    })
                            })
                            .collect();

                        if filtered.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "No archived spike events match the current filter.",
                                )
                                .color(p.text_dim),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("flight_archive_events_scroll")
                                .max_height(210.0)
                                .show(ui, |ui| {
                                    for ev in filtered.iter().take(150) {
                                        egui::Frame::none()
                                            .fill(p.row_base)
                                            .stroke(egui::Stroke::new(1.0_f32, p.border))
                                            .rounding(egui::Rounding::same(5.0))
                                            .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                                            .show(ui, |ui| {
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.label(
                                                        egui::RichText::new(format_datetime_short(
                                                            ev.timestamp_ms,
                                                        ))
                                                        .font(mono(9.8))
                                                        .color(p.text_muted),
                                                    );
                                                    if let Some(ref note) = ev.marker_note {
                                                        badge_pill(
                                                            ui,
                                                            &format!("MARK: {note}"),
                                                            p.cyan,
                                                        );
                                                    }
                                                    for sp in &ev.spikes {
                                                        if *sp != SpikeKind::GpuSpike
                                                            || ev.gpu_spikes.is_empty()
                                                        {
                                                            badge_pill(ui, sp.label(), p.red);
                                                        }
                                                    }
                                                    for gs in &ev.gpu_spikes {
                                                        badge_pill(
                                                            ui,
                                                            &gs.badge_label(),
                                                            flight_gpu_color(p, gs.gpu_index),
                                                        );
                                                    }
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "CPU {:.0}% · RAM {:.0}%",
                                                            ev.cpu_pct, ev.ram_pct
                                                        ))
                                                        .font(mono(9.5))
                                                        .color(p.text_dim),
                                                    );
                                                    if let Some(ref proc_s) = ev.top_cpu_process {
                                                        ui.label(
                                                            egui::RichText::new(proc_s)
                                                                .font(mono(9.5))
                                                                .color(p.text),
                                                        );
                                                    }
                                                    ui.with_layout(
                                                        egui::Layout::right_to_left(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            if ui
                                                                .small_button("Inspect")
                                                                .on_hover_text(format!(
                                                                    "Open {} at frame #{}",
                                                                    ev.session_file, ev.frame_seq
                                                                ))
                                                                .clicked()
                                                            {
                                                                pending_load_archive = Some((
                                                                    ev.session_file.clone(),
                                                                    Some(ev.frame_seq),
                                                                ));
                                                            }
                                                        },
                                                    );
                                                });
                                            });
                                        ui.add_space(3.0);
                                    }
                                });
                        }
                    }
                }
            });
        }

        ui.add_space(6.0);

        let f = &frames[state.selected_idx];

        // 4. Selected Historical Frame Summary Bar (with EVERY GPU + per-GPU spike badges!)
        p.card_frame_compact().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "SNAPSHOT @ {}  (#{})",
                        format_time_hms(f.timestamp_ms),
                        f.seq
                    ))
                    .font(mono(12.0))
                    .strong()
                    .color(if !is_archived && state.follow_live {
                        p.green
                    } else {
                        p.amber
                    }),
                );
                if let Some(ref note) = f.marker_note {
                    badge_pill(ui, &format!("MARK: {note}"), p.cyan);
                }
                badge_pill(
                    ui,
                    &format!("CPU {:.1}%", f.cpu_pct),
                    p.heat_color(f.cpu_pct),
                );
                badge_pill(
                    ui,
                    &format!("RAM {:.1}% ({})", f.ram_pct, format_bytes(f.ram_used_bytes)),
                    p.purple,
                );
                if !f.gpus.is_empty() {
                    for g in &f.gpus {
                        let gcol = flight_gpu_color(p, g.index);
                        let util_txt = g
                            .utilization_pct
                            .map(|u| format!("{u:.0}%"))
                            .unwrap_or_else(|| "N/A".to_string());
                        let vram_suffix = if g.vram_total_bytes > 0 {
                            format!(
                                " · {}/{}",
                                format_bytes(g.vram_used_bytes),
                                format_bytes(g.vram_total_bytes)
                            )
                        } else {
                            String::new()
                        };
                        badge_pill(
                            ui,
                            &format!("GPU {} {util_txt}{vram_suffix}", g.index),
                            gcol,
                        );
                    }
                } else if let Some(g) = f.top_gpu_pct {
                    badge_pill(ui, &format!("GPU {g:.0}%"), p.cyan);
                }
                badge_pill(
                    ui,
                    &format!(
                        "NET ↓{} ↑{}",
                        format_rate(f.net_rx_bps),
                        format_rate(f.net_tx_bps)
                    ),
                    p.green,
                );
                badge_pill(
                    ui,
                    &format!(
                        "DISK R {} W {}",
                        format_rate(f.disk_read_bps),
                        format_rate(f.disk_write_bps)
                    ),
                    p.orange,
                );
                badge_pill(ui, &format!("{} conns", f.active_connections), p.accent);
                for sp in &f.spikes {
                    if *sp != SpikeKind::GpuSpike || f.gpu_spikes.is_empty() {
                        badge_pill(ui, sp.label(), p.red);
                    }
                }
                for gs in &f.gpu_spikes {
                    badge_pill(ui, &gs.badge_label(), p.red);
                }
            });
        });

        ui.add_space(8.0);

        // 5. Top CPU Processes / Top Network Apps / Top Remote Destinations at this frame
        ui.columns(3, |cols| {
            p.card_frame().show(&mut cols[0], |ui| {
                section_heading(ui, p, "Top CPU Processes", Some("at this frame"));
                ui.add_space(4.0);
                for pr in &f.top_processes_cpu {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [130.0, 17.0],
                            egui::Label::new(
                                egui::RichText::new(format!("{} ({})", pr.name, pr.pid)).size(10.5),
                            )
                            .truncate(),
                        );
                        segmented_bar(
                            ui,
                            p,
                            16.5,
                            (pr.cpu_pct / 100.0).clamp(0.0, 1.0),
                            with_alpha(p.heat_color(pr.cpu_pct), 165),
                            &format!("{:.1}%", pr.cpu_pct),
                            &format_bytes(pr.memory_bytes),
                        );
                    });
                }
            });

            p.card_frame().show(&mut cols[1], |ui| {
                section_heading(ui, p, "Top Network Apps", Some("at this frame"));
                ui.add_space(4.0);
                if f.top_processes_net.is_empty() {
                    ui.label(egui::RichText::new("No active network processes.").color(p.text_dim));
                } else {
                    let peak = f
                        .top_processes_net
                        .iter()
                        .map(|x| x.net_tx_bps + x.net_rx_bps)
                        .fold(1.0f64, f64::max);
                    for pr in &f.top_processes_net {
                        let r = pr.net_tx_bps + pr.net_rx_bps;
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [120.0, 17.0],
                                egui::Label::new(egui::RichText::new(&pr.name).size(10.5))
                                    .truncate(),
                            );
                            segmented_bar(
                                ui,
                                p,
                                16.5,
                                (r / peak).max(0.06) as f32,
                                with_alpha(p.green, 160),
                                &format_rate(r),
                                &format!("{}c", pr.connections),
                            );
                        });
                    }
                }
            });

            p.card_frame().show(&mut cols[2], |ui| {
                section_heading(ui, p, "Top Remote Destinations", Some("at this frame"));
                ui.add_space(4.0);
                if f.top_destinations.is_empty() {
                    ui.label(egui::RichText::new("No destinations recorded.").color(p.text_dim));
                } else {
                    for d in &f.top_destinations {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [155.0, 17.0],
                                egui::Label::new(
                                    egui::RichText::new(&d.label).font(mono(9.5)).color(p.cyan),
                                )
                                .truncate(),
                            );
                            ui.label(
                                egui::RichText::new(format!("{} · {}c", d.top_app, d.connections))
                                    .font(mono(9.0))
                                    .color(p.text_muted),
                            );
                        });
                    }
                }
            });
        });
    });

    // Apply deferred archive mutations outside `frames` borrow
    if exit_archived_replay {
        state.archived_replay = None;
        state.follow_live = true;
        state.selected_idx = snap.flight_frames.len().saturating_sub(1);
        state.selected_seq = snap.flight_frames.last().map(|f| f.seq);
        state.status_msg = Some("Returned to live Flight Recorder buffer".to_string());
    }
    if let Some((fname, target_seq)) = pending_load_archive {
        state.load_archived_session(&snap.flight_archive.archive_dir, &fname, target_seq);
    }
    if let Some(fname) = pending_delete_archive {
        if state
            .archived_replay
            .as_ref()
            .is_some_and(|a| a.file_name == fname)
        {
            state.archived_replay = None;
            state.follow_live = true;
        }
        hub.send(HubCommand::DeleteFlightArchiveSession(fname));
        state.archive_loaded_once = false;
    }

    config_changed
}
