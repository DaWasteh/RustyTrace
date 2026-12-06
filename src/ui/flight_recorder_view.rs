//! Flight Recorder view: rewind and step through historical telemetry and spikes.
use crate::telemetry::flight_recorder::FlightRecorder;
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::{GraphStyle, TimeAxisMode};
use crate::ui::charts::{
    badge_pill, draw_flight_timeline_log, format_bytes, format_rate, format_time_hms,
    graph_style_picker, section_heading, segmented_bar, time_axis_toggle,
};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use eframe::egui;

pub struct FlightRecorderViewState {
    pub follow_live: bool,
    pub selected_idx: usize,
    /// Pins paused replay to a specific `FlightFrame::seq` so rolling eviction never drifts the frame.
    pub selected_seq: Option<u64>,
    pub marker_input: String,
    pub status_msg: Option<String>,
}

impl Default for FlightRecorderViewState {
    fn default() -> Self {
        Self {
            follow_live: true,
            selected_idx: 0,
            selected_seq: None,
            marker_input: String::new(),
            status_msg: None,
        }
    }
}

pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut FlightRecorderViewState,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> bool {
    let mut style_changed = false;
    let frames = &snap.flight_frames;
    if frames.is_empty() {
        p.card_frame().show(ui, |ui| {
            ui.label("Buffering first Flight Recorder frames...");
        });
        return false;
    }

    if state.follow_live {
        state.selected_idx = frames.len() - 1;
        state.selected_seq = frames.last().map(|f| f.seq);
    } else if let Some(target_seq) = state.selected_seq {
        // Resolve by immutable `seq` so rolling `pop_front()` never drifts the inspected frame!
        if let Some(pos) = frames.iter().position(|f| f.seq == target_seq) {
            state.selected_idx = pos;
        } else {
            // Frame aged out of the ring buffer -> pin to oldest remaining frame
            state.selected_idx = 0;
            state.selected_seq = frames.first().map(|f| f.seq);
        }
    } else {
        state.selected_idx = state.selected_idx.min(frames.len() - 1);
        state.selected_seq = Some(frames[state.selected_idx].seq);
    }

    let spike_indices: Vec<usize> = frames
        .iter()
        .enumerate()
        .filter(|(_, f)| !f.spikes.is_empty() || f.marker_note.is_some())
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
            } else if i.key_pressed(egui::Key::Space) {
                hub.send(HubCommand::SetFlightRecording(!snap.flight_recording));
            }
        });
    }

    // Transport Controls Bar
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let rec_lbl = if snap.flight_recording {
                "● REC"
            } else {
                "‖ PAUSED"
            };
            badge_pill(
                ui,
                rec_lbl,
                if snap.flight_recording { p.red } else { p.amber },
            );
            if ui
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
            if ui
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
                .on_hover_text("Jump to previous detected spike")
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
                .on_hover_text("Jump to next detected spike")
                .clicked()
            {
                if let Some(&idx) = spike_indices.iter().find(|&&i| i > state.selected_idx) {
                    state.follow_live = false;
                    state.selected_idx = idx;
                    state.selected_seq = Some(frames[state.selected_idx].seq);
                }
            }
            badge_pill(
                ui,
                &format!("{} spikes/marks", spike_indices.len()),
                if spike_indices.is_empty() { p.text_dim } else { p.amber },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Clear").clicked() {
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
                        match FlightRecorder::import_from_file(std::path::Path::new(&path)) {
                            Ok(rec) => {
                                let n = rec.frames.len();
                                state.follow_live = false;
                                state.selected_idx = n.saturating_sub(1);
                                state.selected_seq = rec.frames.last().map(|f| f.seq);
                                state.status_msg = Some(format!(
                                    "Imported {n} frame(s) from {} (host: {})",
                                    path, rec.hostname
                                ));
                                hub.send(HubCommand::ImportFlightFrames(rec.frames));
                            }
                            Err(e) => {
                                state.status_msg = Some(format!("Import failed: {e}"));
                            }
                        }
                    }
                }
                if ui
                    .small_button("Export")
                    .on_hover_text("Export Flight Recorder history as .rtflight.json")
                    .clicked()
                {
                    let mut path = dirs::download_dir()
                        .or_else(dirs::home_dir)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    path.push(format!(
                        "rustytrace_flight_{}.rtflight.json",
                        chrono::Local::now().format("%Y%m%d_%H%M%S")
                    ));
                    match FlightRecorder::export_to_file(frames, &path, &snap.hardware.hostname) {
                        Ok(()) => {
                            state.status_msg = Some(format!("Exported: {}", path.display()))
                        }
                        Err(e) => state.status_msg = Some(format!("Export failed: {e}")),
                    }
                }
            });
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.marker_input)
                    .hint_text("Bookmark note...")
                    .desired_width(180.0),
            );
            if ui
                .small_button("Drop Marker")
                .on_hover_text("Bookmark the newest frame in the Flight Recorder timeline")
                .clicked()
            {
                let note = std::mem::take(&mut state.marker_input);
                hub.send(HubCommand::DropFlightMarker(note));
            }
            ui.label(
                egui::RichText::new("Keys: ←/→ step (Shift ±10) · Space pause")
                    .font(mono(9.5))
                    .color(p.text_dim),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if graph_style_picker(
                    ui,
                    "flight_graph_style_cb",
                    graph_style,
                    GraphStyle::TmogOscilloscope,
                    90.0,
                ) {
                    style_changed = true;
                }
                if time_axis_toggle(ui, time_axis) {
                    style_changed = true;
                }
                ui.label(
                    egui::RichText::new(format!("{}/{}", state.selected_idx + 1, frames.len()))
                        .font(mono(10.0))
                        .color(p.text_muted),
                )
                .on_hover_text(format!(
                    "Frame {} of {} (ring capacity: {} frames)",
                    state.selected_idx + 1,
                    frames.len(),
                    snap.flight_capacity
                ));
            });
        });
        if let Some(ref msg) = state.status_msg {
            ui.label(egui::RichText::new(msg).font(mono(10.0)).color(p.green));
        }
    });

    ui.add_space(6.0);

    // Interactive Rewind Timeline (supports logarithmic compressed scrubbing & peak preservation!)
    p.card_frame().show(ui, |ui| {
        if draw_flight_timeline_log(
            ui,
            p,
            frames,
            &mut state.selected_idx,
            175.0,
            *graph_style,
            *time_axis,
        ) {
            state.follow_live = false;
            state.selected_seq = frames.get(state.selected_idx).map(|f| f.seq);
        }
    });

    ui.add_space(8.0);

    let f = &frames[state.selected_idx];

    // Selected Historical Frame Summary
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
                .color(if state.follow_live { p.green } else { p.amber }),
            );
            if let Some(ref note) = f.marker_note {
                badge_pill(ui, &format!("MARK: {note}"), p.cyan);
            }
            badge_pill(ui, &format!("CPU {:.1}%", f.cpu_pct), p.heat_color(f.cpu_pct));
            badge_pill(
                ui,
                &format!("RAM {:.1}% ({})", f.ram_pct, format_bytes(f.ram_used_bytes)),
                p.purple,
            );
            if let Some(g) = f.top_gpu_pct {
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
                badge_pill(ui, sp.label(), p.red);
            }
        });
    });

    ui.add_space(8.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(3, |cols| {
            // Top CPU at that exact instant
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

            // Top Network Processes at that exact instant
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

            // Top Remote Destinations at that exact instant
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
                                egui::RichText::new(format!(
                                    "{} · {}c",
                                    d.top_app, d.connections
                                ))
                                .font(mono(9.0))
                                .color(p.text_muted),
                            );
                        });
                    }
                }
            });
        });
    });
    style_changed
}
