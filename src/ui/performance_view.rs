//! TMOG-style Performance Oscilloscope View:
//! - Left strip with miniature live sparklines for CPU, Memory, Every GPU separately,
//!   Every Network Adapter, Disk I/O, and Power & Thermals!
//! - CPU Per-Core Grid with P-Core vs E-Core color coding!
//! - Honest sensor readouts (never fabricates fake temperatures!).
use crate::platform::CoreKind;
use crate::telemetry::history::{format_span_label, LogSeriesSnapshot};
use crate::telemetry::TelemetrySnapshot;
use crate::types::{GraphStyle, TimeAxisMode};
use crate::ui::app::NavView;
use crate::ui::charts::{
    badge_pill, core_tile_log, format_bytes, format_rate, format_rate_compact, format_uptime,
    graph_style_picker, oscilloscope_dual_log, oscilloscope_single_log, paint_sparkline_log,
    segmented_bar, time_axis_toggle, TMOG_LINEAR_SPAN_SECS, TMOG_LOG_KNEE_SECS,
    TMOG_MIN_LOG_SPAN_SECS,
};
use crate::ui::theme::{mono, prop, with_alpha, ThemePalette};
use eframe::egui::{self, Align2, Color32, Pos2, Rect, Rounding, Sense, Stroke, Vec2};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerfTarget {
    Cpu,
    Memory,
    Gpu(usize),
    Nic(String),
    DiskIo,
    Disk(String),
    PowerThermals,
}

pub struct PerformanceViewState {
    pub selected: PerfTarget,
    pub show_all_cores: bool,
}

impl Default for PerformanceViewState {
    fn default() -> Self {
        Self {
            selected: PerfTarget::Cpu,
            show_all_cores: true,
        }
    }
}

#[derive(Default)]
pub struct PerformanceOutcome {
    pub navigate_to: Option<NavView>,
    pub goto_process_pid: Option<u32>,
    pub graph_style_changed: bool,
    pub toggle_summary_view: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    state: &mut PerformanceViewState,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
    show_kernel_times: &mut bool,
    summary_mode: bool,
) -> PerformanceOutcome {
    let mut out = PerformanceOutcome::default();

    // Compact top control bar: 1-click Tricorder <-> TMOG view toggle + Log/Lin + Graph Style
    let span_txt = match *time_axis {
        TimeAxisMode::Logarithmic => {
            let s = snap.cpu_log.span_secs();
            if s >= 1.0 {
                format!("Log · {}", format_span_label(s))
            } else {
                "Log".to_string()
            }
        }
        TimeAxisMode::Linear => format!("Lin · {}", format_span_label(TMOG_LINEAR_SPAN_SECS)),
    };
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("View:")
                    .size(10.5)
                    .color(p.text_muted),
            );
            if ui
                .selectable_label(false, "Tricorder (30 FPS)")
                .on_hover_text("Switch to System Tricorder tile grid (Ctrl+T)")
                .clicked()
            {
                out.navigate_to = Some(NavView::Tricorder);
            }
            let _ = ui.selectable_label(true, format!("Oscilloscope ({span_txt})"));

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .selectable_label(summary_mode, if summary_mode { "Full View" } else { "Summary" })
                    .on_hover_text("Summary view: hide sidebar and chrome (or double-click a graph; Esc to exit)")
                    .clicked()
                {
                    out.toggle_summary_view = true;
                }
                ui.separator();
                if graph_style_picker(
                    ui,
                    "perf_graph_style_cb",
                    graph_style,
                    GraphStyle::TmogOscilloscope,
                    104.0,
                ) {
                    out.graph_style_changed = true;
                }
                ui.label(
                    egui::RichText::new("Style:")
                        .size(10.5)
                        .color(p.text_muted),
                );
                ui.separator();
                if time_axis_toggle(ui, time_axis) {
                    out.graph_style_changed = true;
                }
                ui.label(
                    egui::RichText::new("Axis:")
                        .size(10.5)
                        .color(p.text_muted),
                );
            });
        });
    });
    ui.add_space(6.0);

    let style = *graph_style;
    let axis = *time_axis;
    let empty_log = LogSeriesSnapshot::default();
    let strip_w = 248.0;
    let detail_h = ui.available_height().max(320.0);

    ui.horizontal_top(|ui| {
        // ── Left Selector Strip (TMOG / Classic NT Task Manager) ────────────
        ui.vertical(|ui| {
            ui.set_width(strip_w);
            egui::ScrollArea::vertical()
                .id_salt("perf_strip")
                .max_height(detail_h)
                .show(ui, |ui| {
                    if selector_tile(
                        ui,
                        p,
                        strip_w - 6.0,
                        "CPU",
                        &format!(
                            "{:.1}%  {:.2} GHz",
                            snap.cpu_global_pct,
                            snap.cpu_freq_mhz as f32 / 1000.0
                        ),
                        p.accent,
                        &snap.cpu_log,
                        Some(100.0),
                        state.selected == PerfTarget::Cpu,
                        style,
                        axis,
                    ) {
                        state.selected = PerfTarget::Cpu;
                    }
                    ui.add_space(5.0);

                    if selector_tile(
                        ui,
                        p,
                        strip_w - 6.0,
                        "Memory",
                        &format!(
                            "{:.1}/{:.1} GB ({:.0}%)",
                            snap.ram_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                            snap.ram_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                            snap.ram_pct
                        ),
                        p.purple,
                        &snap.ram_log,
                        Some(100.0),
                        state.selected == PerfTarget::Memory,
                        style,
                        axis,
                    ) {
                        state.selected = PerfTarget::Memory;
                    }
                    ui.add_space(5.0);

                    // Every GPU gets its own live strip item!
                    for (i, g) in snap.gpus.iter().enumerate() {
                        let hist = snap.gpu_util_log.get(i).unwrap_or(&empty_log);
                        let sub = format!(
                            "{} · {}",
                            g.utilization_pct
                                .map(|u| format!("{u:.0}%"))
                                .unwrap_or_else(|| "N/A".into()),
                            g.name.chars().take(18).collect::<String>()
                        );
                        if selector_tile(
                            ui,
                            p,
                            strip_w - 6.0,
                            &format!("GPU {i} ({})", g.vendor),
                            &sub,
                            p.cyan,
                            hist,
                            Some(100.0),
                            state.selected == PerfTarget::Gpu(i),
                            style,
                            axis,
                        ) {
                            state.selected = PerfTarget::Gpu(i);
                        }
                        ui.add_space(5.0);
                    }

                    // Disk I/O (aggregate) + per-physical-disk selector tiles
                    if selector_tile(
                        ui,
                        p,
                        strip_w - 6.0,
                        "Disk I/O (All)",
                        &format!(
                            "R {}  W {}",
                            format_rate_compact(snap.disk_total_read_bps),
                            format_rate_compact(snap.disk_total_write_bps)
                        ),
                        p.amber,
                        &snap.disk_read_log,
                        None,
                        state.selected == PerfTarget::DiskIo,
                        style,
                        axis,
                    ) {
                        state.selected = PerfTarget::DiskIo;
                    }
                    ui.add_space(5.0);

                    for pd in &snap.physical_disks {
                        let dlog = snap
                            .disk_io_logs
                            .get(&pd.instance)
                            .map(|l| &l.active_pct)
                            .unwrap_or(&empty_log);
                        let short: String = format!("Disk {}", pd.instance).chars().take(19).collect();
                        let sub = format!(
                            "{:.0}% · R {} W {}",
                            pd.active_pct,
                            format_rate_compact(pd.read_bps),
                            format_rate_compact(pd.write_bps)
                        );
                        if selector_tile(
                            ui,
                            p,
                            strip_w - 6.0,
                            &short,
                            &sub,
                            p.orange,
                            dlog,
                            Some(100.0),
                            state.selected == PerfTarget::Disk(pd.instance.clone()),
                            style,
                            axis,
                        ) {
                            state.selected = PerfTarget::Disk(pd.instance.clone());
                        }
                        ui.add_space(5.0);
                    }

                    // Network adapters (top 6 active / non-empty)
                    for nic in snap.nics.iter().take(6) {
                        let short: String = nic.name.chars().take(16).collect();
                        let sub = format!(
                            "↓{}  ↑{}",
                            format_rate_compact(nic.rx_rate_bps),
                            format_rate_compact(nic.tx_rate_bps)
                        );
                        if selector_tile(
                            ui,
                            p,
                            strip_w - 6.0,
                            &short,
                            &sub,
                            p.green,
                            &nic.rx_log,
                            None,
                            state.selected == PerfTarget::Nic(nic.name.clone()),
                            style,
                            axis,
                        ) {
                            state.selected = PerfTarget::Nic(nic.name.clone());
                        }
                        ui.add_space(5.0);
                    }

                    // Power & Thermals
                    if selector_tile(
                        ui,
                        p,
                        strip_w - 6.0,
                        "Power & Temp",
                        &snap.power.status_label.chars().take(22).collect::<String>(),
                        p.orange,
                        &empty_log,
                        None,
                        state.selected == PerfTarget::PowerThermals,
                        style,
                        axis,
                    ) {
                        state.selected = PerfTarget::PowerThermals;
                    }
                });
        });

        ui.add_space(8.0);

        // ── Right Detail Oscilloscope Pane ──────────────────────────────────
        ui.vertical(|ui| {
            egui::ScrollArea::vertical()
                .id_salt("perf_detail")
                .max_height(detail_h)
                .show(ui, |ui| match &state.selected {
                    PerfTarget::Cpu => {
                        let (k_chg, dbl) = render_cpu_detail(
                            ui,
                            p,
                            snap,
                            &mut state.show_all_cores,
                            show_kernel_times,
                            style,
                            axis,
                        );
                        out.graph_style_changed |= k_chg;
                        out.toggle_summary_view |= dbl;
                    }
                    PerfTarget::Memory => {
                        let (dbl, jump_pid) = render_memory_detail(ui, p, snap, style, axis);
                        out.toggle_summary_view |= dbl;
                        if jump_pid.is_some() {
                            out.goto_process_pid = jump_pid;
                        }
                    }
                    PerfTarget::Gpu(idx) => {
                        out.toggle_summary_view |=
                            render_gpu_detail(ui, p, snap, *idx, style, axis);
                    }
                    PerfTarget::Nic(name) => {
                        out.toggle_summary_view |=
                            render_nic_detail(ui, p, snap, name, style, axis);
                    }
                    PerfTarget::DiskIo => {
                        let (dbl, pick_disk) = render_disk_detail(ui, p, snap, style, axis);
                        out.toggle_summary_view |= dbl;
                        if let Some(inst) = pick_disk {
                            state.selected = PerfTarget::Disk(inst);
                        }
                    }
                    PerfTarget::Disk(inst) => {
                        let inst_c = inst.clone();
                        out.toggle_summary_view |=
                            render_single_disk_detail(ui, p, snap, &inst_c, style, axis);
                    }
                    PerfTarget::PowerThermals => render_power_thermals(ui, p, snap),
                });
        });
    });

    out
}

#[allow(clippy::too_many_arguments)]
fn render_cpu_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    show_all_cores: &mut bool,
    show_kernel_times: &mut bool,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> (bool, bool) {
    let mut kernel_changed = false;
    let mut dbl_clicked = false;
    p.card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("CPU").size(18.0).strong());
            ui.label(
                egui::RichText::new(&snap.hardware.cpu_brand)
                    .size(12.5)
                    .color(p.text_muted),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(show_all_cores, "Per-Core Grid");
                if ui
                    .checkbox(show_kernel_times, "Kernel Times")
                    .on_hover_text("Overlay kernel-mode CPU time in red")
                    .changed()
                {
                    kernel_changed = true;
                }
                if snap.hardware.p_core_count > 0 && snap.hardware.e_core_count > 0 {
                    badge_pill(
                        ui,
                        &format!("E-Cores: {}", snap.hardware.e_core_count),
                        p.e_core,
                    );
                    badge_pill(
                        ui,
                        &format!("P-Cores: {}", snap.hardware.p_core_count),
                        p.p_core,
                    );
                }
            });
        });

        ui.add_space(8.0);
        let cpu_title = match axis {
            TimeAxisMode::Logarithmic => "Overall CPU Utilization (Log · Peak-Preserving)",
            TimeAxisMode::Linear => "Overall CPU Utilization (Linear 120s)",
        };
        let overlay = (*show_kernel_times && !snap.cpu_kernel_log.is_empty())
            .then_some(("Kernel", &snap.cpu_kernel_log, p.red));
        let r = oscilloscope_single_log(
            ui,
            p,
            210.0,
            &snap.cpu_log,
            p.accent,
            Some(100.0),
            |v| format!("{v:.1}%"),
            cpu_title,
            style,
            axis,
            overlay,
        );
        if r.double_clicked() {
            dbl_clicked = true;
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            stat_box(ui, p, "Utilization", &format!("{:.1}%", snap.cpu_global_pct), p.heat_color(snap.cpu_global_pct));
            if let Some(kp) = snap.cpu_kernel_pct {
                stat_box(ui, p, "Kernel", &format!("{kp:.1}%"), p.red);
            }
            stat_box(
                ui,
                p,
                "Avg Clock",
                &format!("{:.2} GHz", snap.cpu_freq_mhz as f32 / 1000.0),
                p.accent,
            );
            stat_box(
                ui,
                p,
                "Cores / Threads",
                &format!(
                    "{}C / {}T",
                    snap.hardware.cpu_physical_cores, snap.hardware.cpu_logical_cores
                ),
                p.cyan,
            );
            if snap.hardware.cpu_sockets > 0 {
                stat_box(ui, p, "Sockets", &snap.hardware.cpu_sockets.to_string(), p.text_muted);
            }
            stat_box(ui, p, "Processes", &snap.processes.len().to_string(), p.text);
            if snap.sys_perf.thread_count > 0 {
                stat_box(ui, p, "Threads", &snap.sys_perf.thread_count.to_string(), p.text_muted);
            }
            if snap.sys_perf.handle_count > 0 {
                stat_box(ui, p, "Handles", &snap.sys_perf.handle_count.to_string(), p.text_muted);
            }
            if snap.hardware.l1_cache_bytes > 0 {
                stat_box(ui, p, "L1 Cache", &format_bytes(snap.hardware.l1_cache_bytes), p.text_muted);
            }
            if snap.hardware.l2_cache_bytes > 0 {
                stat_box(ui, p, "L2 Cache", &format_bytes(snap.hardware.l2_cache_bytes), p.text_muted);
            }
            if snap.hardware.l3_cache_bytes > 0 {
                stat_box(ui, p, "L3 Cache", &format_bytes(snap.hardware.l3_cache_bytes), p.text_muted);
            }
            stat_box(ui, p, "Uptime", &format_uptime(snap.uptime_secs), p.green);
        });

        if *show_all_cores && !snap.per_core_pct.is_empty() {
            ui.add_space(12.0);
            let parked_cnt = snap.parked_cores.iter().filter(|&&b| b).count();
            let core_hdr = if parked_cnt > 0 {
                format!(
                    "Logical Processor Activity (P = Performance, E = Efficiency, C = Standard · {parked_cnt} parked)"
                )
            } else {
                "Logical Processor Activity (P = Performance, E = Efficiency, C = Standard)"
                    .to_string()
            };
            ui.label(egui::RichText::new(core_hdr).size(11.5).color(p.text_muted));
            ui.add_space(6.0);
            let n = snap.per_core_pct.len();
            let avail_w = ui.available_width();
            let cols = if n <= 4 {
                n
            } else if n <= 8 {
                4
            } else if n <= 16 {
                ((avail_w / 120.0) as usize).clamp(4, 8)
            } else {
                ((avail_w / 95.0) as usize).clamp(4, 8)
            };
            let gap = 6.0;
            let tw = ((avail_w - gap * (cols - 1) as f32) / cols as f32).max(70.0);
            let th = if n > 16 { 54.0 } else { 64.0 };

            let empty = LogSeriesSnapshot::default();
            let mut i = 0;
            while i < n {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for c in i..(i + cols).min(n) {
                        let kind = snap
                            .core_kinds
                            .get(c)
                            .copied()
                            .unwrap_or(CoreKind::Standard);
                        let pct = snap.per_core_pct[c];
                        let freq = snap.per_core_freq_mhz.get(c).copied().unwrap_or(0);
                        let parked = snap.parked_cores.get(c).copied().unwrap_or(false);
                        let hist = snap.per_core_log.get(c).unwrap_or(&empty);
                        core_tile_log(ui, p, tw, th, c, kind, pct, freq, parked, hist, style, axis);
                    }
                });
                ui.add_space(gap);
                i += cols;
            }
        }
    });
    (kernel_changed, dbl_clicked)
}

fn render_memory_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> (bool, Option<u32>) {
    let mut dbl_clicked = false;
    let mut goto_pid: Option<u32> = None;
    p.card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Memory").size(18.0).strong());
            ui.label(
                egui::RichText::new(format_bytes(snap.ram_total_bytes))
                    .font(mono(13.0))
                    .color(p.text_muted),
            );
        });
        ui.add_space(8.0);
        if oscilloscope_single_log(
            ui,
            p,
            215.0,
            &snap.ram_log,
            p.purple,
            Some(100.0),
            |v| format!("{v:.1}%"),
            "Physical RAM Usage (%)",
            style,
            axis,
            None,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        ui.add_space(10.0);
        ui.label(egui::RichText::new("Memory Composition").size(11.5).color(p.text_muted));
        let has_comp = snap.sys_perf.standby_bytes > 0 || snap.sys_perf.modified_bytes > 0;
        if has_comp && snap.ram_total_bytes > 0 {
            let total = snap.ram_total_bytes as f64;
            let modified = snap.sys_perf.modified_bytes.min(snap.ram_total_bytes);
            let standby = snap.sys_perf.standby_bytes.min(snap.ram_available_bytes);
            let free = if snap.sys_perf.free_bytes > 0 {
                snap.sys_perf.free_bytes.min(snap.ram_available_bytes)
            } else {
                snap.ram_available_bytes.saturating_sub(standby)
            };
            let in_use = snap
                .ram_total_bytes
                .saturating_sub(modified.saturating_add(standby).saturating_add(free));
            let segs = [
                ("In Use", in_use, p.purple),
                ("Modified", modified, p.amber),
                ("Standby", standby, p.cyan),
                ("Free", free, with_alpha(p.green, 120)),
            ];
            let bar_w = ui.available_width().max(120.0);
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(bar_w, 24.0), Sense::hover());
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, Rounding::same(4.0), p.chart_bg);
            let mut x = rect.min.x;
            for (_, bytes, col) in segs {
                let sw = ((bytes as f64 / total) * rect.width() as f64) as f32;
                if sw > 0.5 {
                    let sr = Rect::from_min_max(
                        Pos2::new(x, rect.min.y),
                        Pos2::new((x + sw).min(rect.max.x), rect.max.y),
                    );
                    painter.rect_filled(sr, Rounding::same(0.0), with_alpha(col, 200));
                    x += sw;
                }
            }
            painter.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, p.border));
            resp.on_hover_text(format!(
                "In Use: {} ({:.1}%)\nModified: {} ({:.1}%)\nStandby (Cached): {} ({:.1}%)\nFree: {} ({:.1}%)",
                format_bytes(in_use),
                in_use as f64 / total * 100.0,
                format_bytes(modified),
                modified as f64 / total * 100.0,
                format_bytes(standby),
                standby as f64 / total * 100.0,
                format_bytes(free),
                free as f64 / total * 100.0,
            ));
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                for (lbl, bytes, col) in segs {
                    let (sw_r, _) = ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                    ui.painter().rect_filled(sw_r, 2.0, col);
                    ui.label(
                        egui::RichText::new(format!("{lbl}: {}", format_bytes(bytes)))
                            .font(mono(9.5))
                            .color(p.text_muted),
                    );
                    ui.add_space(6.0);
                }
            });
        } else {
            segmented_bar(
                ui,
                p,
                24.0,
                snap.ram_pct / 100.0,
                with_alpha(p.purple, 195),
                &format!("In Use: {} ({:.1}%)", format_bytes(snap.ram_used_bytes), snap.ram_pct),
                &format!("Available: {}", format_bytes(snap.ram_available_bytes)),
            );
        }
        if snap.sys_perf.commit_limit_bytes > 0 {
            ui.add_space(6.0);
            let cfrac = (snap.sys_perf.commit_total_bytes as f64
                / snap.sys_perf.commit_limit_bytes as f64)
                .clamp(0.0, 1.0) as f32;
            segmented_bar(
                ui,
                p,
                20.0,
                cfrac,
                with_alpha(p.cyan, 175),
                &format!(
                    "Committed: {} ({:.1}%)",
                    format_bytes(snap.sys_perf.commit_total_bytes),
                    cfrac * 100.0
                ),
                &format!("Limit: {}", format_bytes(snap.sys_perf.commit_limit_bytes)),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                stat_box(
                    ui,
                    p,
                    "In Use",
                    &format_bytes(snap.ram_used_bytes),
                    p.purple,
                );
                stat_box(
                    ui,
                    p,
                    "Available",
                    &format_bytes(snap.ram_available_bytes),
                    p.green,
                );
                if snap.sys_perf.system_cache_bytes > 0 {
                    stat_box(
                        ui,
                        p,
                        "Cached",
                        &format_bytes(snap.sys_perf.system_cache_bytes),
                        p.cyan,
                    );
                }
                if snap.sys_perf.kernel_paged_bytes > 0 {
                    stat_box(
                        ui,
                        p,
                        "Paged Pool",
                        &format_bytes(snap.sys_perf.kernel_paged_bytes),
                        p.accent,
                    );
                }
                if snap.sys_perf.kernel_nonpaged_bytes > 0 {
                    stat_box(
                        ui,
                        p,
                        "Non-Paged Pool",
                        &format_bytes(snap.sys_perf.kernel_nonpaged_bytes),
                        p.amber,
                    );
                }
            });
        } else if snap.swap_total_bytes > 0 {
            ui.add_space(6.0);
            let sfrac = snap.swap_used_bytes as f32 / snap.swap_total_bytes as f32;
            segmented_bar(
                ui,
                p,
                20.0,
                sfrac,
                with_alpha(p.amber, 175),
                &format!("Swap / Commit Surplus: {}", format_bytes(snap.swap_used_bytes)),
                &format!("Total: {}", format_bytes(snap.swap_total_bytes)),
            );
        }

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("Top Memory Consumers (click to open in Processes)")
                .strong()
                .size(12.5),
        );
        ui.add_space(4.0);
        let mut by_mem: Vec<&crate::telemetry::RichProcess> = snap.processes.iter().collect();
        by_mem.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
        let top_m = by_mem.first().map(|x| x.memory_bytes).unwrap_or(1).max(1) as f32;
        for pr in by_mem.into_iter().take(10) {
            ui.horizontal(|ui| {
                let lbl_resp = ui
                    .add_sized(
                        [180.0, 18.0],
                        egui::Label::new(
                            egui::RichText::new(format!("{} ({})", pr.name, pr.pid))
                                .size(11.0)
                                .color(p.accent),
                        )
                        .truncate()
                        .sense(Sense::click()),
                    )
                    .on_hover_text("Click to inspect process in Processes view");
                if lbl_resp.clicked() {
                    goto_pid = Some(pr.pid);
                }
                segmented_bar(
                    ui,
                    p,
                    16.0,
                    pr.memory_bytes as f32 / top_m,
                    with_alpha(p.purple, 150),
                    &format_bytes(pr.memory_bytes),
                    &format!(
                        "{:.1}%",
                        pr.memory_bytes as f64 / snap.ram_total_bytes.max(1) as f64 * 100.0
                    ),
                );
            });
        }
    });
    (dbl_clicked, goto_pid)
}

fn render_gpu_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    idx: usize,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> bool {
    let Some(g) = snap.gpus.get(idx) else {
        ui.label("GPU not found.");
        return false;
    };
    let mut dbl_clicked = false;
    let empty = LogSeriesSnapshot::default();
    let hist = snap.gpu_util_log.get(idx).unwrap_or(&empty);
    let engs = snap.gpu_engine_logs.get(idx);

    p.card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("GPU {}", g.index)).size(18.0).strong());
            ui.label(egui::RichText::new(&g.name).size(13.0).color(p.text_muted));
            badge_pill(ui, &g.vendor, p.cyan);
        });
        ui.add_space(8.0);
        if oscilloscope_single_log(
            ui,
            p,
            165.0,
            hist,
            p.cyan,
            Some(100.0),
            |v| format!("{v:.1}%"),
            "Overall Peak Engine Utilization (%)",
            style,
            axis,
            None,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        // Classic 4-Quadrant GPU Engine Multi-Graphs (3D / Copy / Video / Compute)
        if let Some(el) = engs {
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                oscilloscope_single_log(
                    &mut cols[0],
                    p,
                    108.0,
                    &el.eng_3d,
                    p.accent,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    "3D Engine",
                    style,
                    axis,
                    None,
                );
                oscilloscope_single_log(
                    &mut cols[1],
                    p,
                    108.0,
                    &el.eng_copy,
                    p.green,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    "Copy Engine",
                    style,
                    axis,
                    None,
                );
            });
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                oscilloscope_single_log(
                    &mut cols[0],
                    p,
                    108.0,
                    &el.eng_video,
                    p.purple,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    "Video Decode / Encode",
                    style,
                    axis,
                    None,
                );
                oscilloscope_single_log(
                    &mut cols[1],
                    p,
                    108.0,
                    &el.eng_compute,
                    p.amber,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    "Compute / CUDA",
                    style,
                    axis,
                    None,
                );
            });
            if g.vram_total_bytes > 0 && g.shared_total_bytes > 0 {
                ui.add_space(6.0);
                ui.columns(2, |cols| {
                    oscilloscope_single_log(
                        &mut cols[0],
                        p,
                        98.0,
                        &el.vram_pct,
                        p.cyan,
                        Some(100.0),
                        |v| format!("{v:.0}%"),
                        &format!(
                            "Dedicated VRAM ({} / {})",
                            format_bytes(g.vram_used_bytes),
                            format_bytes(g.vram_total_bytes)
                        ),
                        style,
                        axis,
                        None,
                    );
                    oscilloscope_single_log(
                        &mut cols[1],
                        p,
                        98.0,
                        &el.shared_vram_pct,
                        p.accent,
                        Some(100.0),
                        |v| format!("{v:.0}%"),
                        &format!(
                            "Shared GPU Memory ({} / {})",
                            format_bytes(g.shared_used_bytes),
                            format_bytes(g.shared_total_bytes)
                        ),
                        style,
                        axis,
                        None,
                    );
                });
            } else if g.vram_total_bytes > 0 {
                ui.add_space(6.0);
                oscilloscope_single_log(
                    ui,
                    p,
                    98.0,
                    &el.vram_pct,
                    p.cyan,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    &format!(
                        "Dedicated GPU Memory ({} / {})",
                        format_bytes(g.vram_used_bytes),
                        format_bytes(g.vram_total_bytes)
                    ),
                    style,
                    axis,
                    None,
                );
            } else if g.shared_total_bytes > 0 {
                ui.add_space(6.0);
                oscilloscope_single_log(
                    ui,
                    p,
                    98.0,
                    &el.shared_vram_pct,
                    p.accent,
                    Some(100.0),
                    |v| format!("{v:.0}%"),
                    &format!(
                        "Shared GPU Memory ({} / {})",
                        format_bytes(g.shared_used_bytes),
                        format_bytes(g.shared_total_bytes)
                    ),
                    style,
                    axis,
                    None,
                );
            }
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            stat_box(
                ui,
                p,
                "Overall",
                &g.utilization_pct
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "N/A".into()),
                p.cyan,
            );
            stat_box(
                ui,
                p,
                "3D Engine",
                &g.engine_3d_pct
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "N/A".into()),
                p.accent,
            );
            stat_box(
                ui,
                p,
                "Copy",
                &g.engine_copy_pct
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "N/A".into()),
                p.green,
            );
            stat_box(
                ui,
                p,
                "Video",
                &g.engine_video_pct
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "N/A".into()),
                p.purple,
            );
            stat_box(
                ui,
                p,
                "Compute",
                &g.engine_compute_pct
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "N/A".into()),
                p.amber,
            );
            stat_box(
                ui,
                p,
                "Temp",
                &g.temperature_c
                    .map(|t| format!("{t:.0} °C"))
                    .unwrap_or_else(|| "No sensor".into()),
                p.orange,
            );
        });
        ui.add_space(10.0);
        if g.vram_total_bytes > 0 {
            let vf = g.vram_used_bytes as f32 / g.vram_total_bytes as f32;
            ui.label(egui::RichText::new("Dedicated Video Memory (VRAM)").size(11.5).color(p.text_muted));
            segmented_bar(
                ui,
                p,
                22.0,
                vf,
                with_alpha(p.cyan, 185),
                &format!("Used: {} ({:.1}%)", format_bytes(g.vram_used_bytes), vf * 100.0),
                &format!("Total: {}", format_bytes(g.vram_total_bytes)),
            );
        }
        if g.shared_total_bytes > 0 {
            ui.add_space(6.0);
            let sf = g.shared_used_bytes as f32 / g.shared_total_bytes as f32;
            ui.label(egui::RichText::new("Shared GPU Memory").size(11.5).color(p.text_muted));
            segmented_bar(
                ui,
                p,
                18.0,
                sf,
                with_alpha(p.accent, 150),
                &format!("Used: {}", format_bytes(g.shared_used_bytes)),
                &format!("Total: {}", format_bytes(g.shared_total_bytes)),
            );
        }
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(format!("Adapter LUID / ID: {}", g.luid_key))
                .font(mono(9.5))
                .color(p.text_dim),
        );
    });
    dbl_clicked
}

fn render_nic_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    name: &str,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> bool {
    let Some(nic) = snap.nics.iter().find(|n| n.name == name) else {
        ui.label("Adapter no longer present.");
        return false;
    };
    let mut dbl_clicked = false;
    p.card_frame().show(ui, |ui| {
        ui.label(egui::RichText::new(&nic.name).size(17.0).strong());
        ui.label(
            egui::RichText::new(format!(
                "MAC: {}   ·   IPs: {}",
                nic.mac,
                if nic.ips.is_empty() {
                    "—".to_string()
                } else {
                    nic.ips.join(", ")
                }
            ))
            .font(mono(10.5))
            .color(p.text_muted),
        );
        ui.add_space(8.0);
        if oscilloscope_dual_log(
            ui,
            p,
            225.0,
            "↓ Receive",
            &nic.rx_log,
            p.green,
            "↑ Send",
            &nic.tx_log,
            p.cyan,
            None,
            |v| format_rate(v as f64),
            style,
            axis,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            stat_box(ui, p, "Receive Rate", &format_rate(nic.rx_rate_bps), p.green);
            stat_box(ui, p, "Send Rate", &format_rate(nic.tx_rate_bps), p.cyan);
            stat_box(ui, p, "Total Recv", &format_bytes(nic.total_rx_bytes), p.text);
            stat_box(ui, p, "Total Sent", &format_bytes(nic.total_tx_bytes), p.text);
            stat_box(
                ui,
                p,
                "Packets (R/T)",
                &format!("{} / {}", nic.packets_rx, nic.packets_tx),
                p.text_muted,
            );
            stat_box(
                ui,
                p,
                "Errors (R/T)",
                &format!("{} / {}", nic.errors_rx, nic.errors_tx),
                if nic.errors_rx + nic.errors_tx > 0 { p.red } else { p.green },
            );
        });
    });
    dbl_clicked
}

fn render_disk_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> (bool, Option<String>) {
    let mut dbl_clicked = false;
    let mut pick_disk: Option<String> = None;
    p.card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(if snap.disk_io_is_hardware {
                    "Physical Disk I/O (Hardware PDH)"
                } else {
                    "Aggregate Process Disk I/O (Fallback)"
                })
                .size(17.0)
                .strong(),
            );
            badge_pill(
                ui,
                if snap.disk_io_is_hardware { "HARDWARE" } else { "PROCESS IO" },
                if snap.disk_io_is_hardware { p.green } else { p.amber },
            );
        });
        ui.add_space(8.0);
        if oscilloscope_dual_log(
            ui,
            p,
            215.0,
            "Read",
            &snap.disk_read_log,
            p.amber,
            "Write",
            &snap.disk_write_log,
            p.orange,
            None,
            |v| format_rate(v as f64),
            style,
            axis,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        if !snap.physical_disks.is_empty() {
            ui.add_space(10.0);
            ui.label(egui::RichText::new("Per-Physical-Disk Live Counters").strong().size(12.5));
            ui.add_space(4.0);
            for pd in &snap.physical_disks {
                egui::Frame::none()
                    .fill(p.card_alt)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .rounding(Rounding::same(5.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .small_button("Open Graph →")
                                .on_hover_text("Inspect live per-disk oscilloscope")
                                .clicked()
                            {
                                pick_disk = Some(pd.instance.clone());
                            }
                            ui.label(
                                egui::RichText::new(format!("Disk {}", pd.instance))
                                    .font(mono(11.0))
                                    .strong()
                                    .color(p.text),
                            );
                            badge_pill(
                                ui,
                                &format!("Active {:.0}%", pd.active_pct),
                                p.heat_color(pd.active_pct),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "R {}  ·  W {}  ·  IOPS {:.0}R/{:.0}W  ·  Queue {:.1}",
                                    format_rate(pd.read_bps),
                                    format_rate(pd.write_bps),
                                    pd.read_iops,
                                    pd.write_iops,
                                    pd.queue_depth
                                ))
                                .font(mono(10.0))
                                .color(p.text_muted),
                            );
                        });
                    });
                ui.add_space(3.0);
            }
        }
        ui.add_space(12.0);
        ui.label(egui::RichText::new("Mounted Volumes").strong().size(13.0));
        ui.add_space(4.0);
        for d in &snap.disks {
            let frac = if d.total_bytes > 0 {
                d.used_bytes as f32 / d.total_bytes as f32
            } else {
                0.0
            };
            ui.label(
                egui::RichText::new(format!(
                    "{}  {}  ({} · {})",
                    d.mount_point, d.name, d.kind, d.file_system
                ))
                .font(mono(11.0)),
            );
            segmented_bar(
                ui,
                p,
                18.0,
                frac,
                with_alpha(if frac > 0.9 { p.red } else { p.amber }, 175),
                &format!("{} used ({:.1}%)", format_bytes(d.used_bytes), frac * 100.0),
                &format!("{} / {}", format_bytes(d.available_bytes), format_bytes(d.total_bytes)),
            );
            ui.add_space(6.0);
        }
    });
    (dbl_clicked, pick_disk)
}

fn render_single_disk_detail(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    instance: &str,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> bool {
    let Some(pd) = snap.physical_disks.iter().find(|d| d.instance == instance) else {
        ui.label("Physical disk no longer present.");
        return false;
    };
    let mut dbl_clicked = false;
    let empty = LogSeriesSnapshot::default();
    let logs = snap.disk_io_logs.get(instance);
    let r_log = logs.map(|l| &l.read_bps).unwrap_or(&empty);
    let w_log = logs.map(|l| &l.write_bps).unwrap_or(&empty);
    let a_log = logs.map(|l| &l.active_pct).unwrap_or(&empty);

    p.card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!("Physical Disk {instance}"))
                    .size(17.5)
                    .strong(),
            );
            badge_pill(
                ui,
                &format!("Active {:.0}%", pd.active_pct),
                p.heat_color(pd.active_pct),
            );
            badge_pill(ui, "HARDWARE", p.green);
        });
        ui.add_space(8.0);
        if oscilloscope_single_log(
            ui,
            p,
            145.0,
            a_log,
            p.orange,
            Some(100.0),
            |v| format!("{v:.0}%"),
            "Active Time (%)",
            style,
            axis,
            None,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        ui.add_space(8.0);
        if oscilloscope_dual_log(
            ui,
            p,
            165.0,
            "Read",
            r_log,
            p.amber,
            "Write",
            w_log,
            p.orange,
            None,
            |v| format_rate(v as f64),
            style,
            axis,
        )
        .double_clicked()
        {
            dbl_clicked = true;
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            stat_box(ui, p, "Read Rate", &format_rate(pd.read_bps), p.amber);
            stat_box(ui, p, "Write Rate", &format_rate(pd.write_bps), p.orange);
            stat_box(ui, p, "Read IOPS", &format!("{:.0}/s", pd.read_iops), p.text);
            stat_box(ui, p, "Write IOPS", &format!("{:.0}/s", pd.write_iops), p.text);
            stat_box(
                ui,
                p,
                "Queue Depth",
                &format!("{:.1}", pd.queue_depth),
                if pd.queue_depth > 4.0 { p.amber } else { p.green },
            );
            stat_box(
                ui,
                p,
                "Active Time",
                &format!("{:.1}%", pd.active_pct),
                p.heat_color(pd.active_pct),
            );
        });
    });
    dbl_clicked
}

fn render_power_thermals(ui: &mut egui::Ui, p: &ThemePalette, snap: &TelemetrySnapshot) {
    p.card_frame().show(ui, |ui| {
        ui.label(egui::RichText::new("Power & Thermal Sensors").size(17.0).strong());
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            stat_box(ui, p, "Power State", &snap.power.status_label, p.green);
            if let Some(pct) = snap.power.battery_percent {
                stat_box(ui, p, "Battery", &format!("{pct}%"), p.amber);
            }
            if let Some(secs) = snap.power.battery_life_secs {
                stat_box(ui, p, "Est. Remaining", &format_uptime(secs as u64), p.cyan);
            }
        });
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("Hardware Temperature Sensors")
                .size(11.5)
                .color(p.text_muted),
        );
        ui.add_space(6.0);
        if snap.thermals.is_empty() {
            egui::Frame::none()
                .fill(p.card_alt)
                .stroke(Stroke::new(1.0_f32, p.border))
                .rounding(6.0)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(
                            "No OS thermal zones reported. On Windows, CPU and motherboard temperatures require ACPI exposure or a kernel driver. See Storage & SMART for drive temperatures.",
                        )
                        .size(11.5)
                        .color(p.text_muted),
                    );
                });
        } else {
            for t in &snap.thermals {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [220.0, 20.0],
                        egui::Label::new(egui::RichText::new(&t.label).size(11.5)).truncate(),
                    );
                    if let Some(temp) = t.temp_c {
                        let col = if temp >= 85.0 {
                            p.red
                        } else if temp >= 65.0 {
                            p.amber
                        } else {
                            p.green
                        };
                        segmented_bar(
                            ui,
                            p,
                            18.0,
                            (temp / 110.0).clamp(0.0, 1.0),
                            with_alpha(col, 175),
                            &format!("{temp:.1} °C"),
                            &t.critical_c
                                .map(|c| format!("crit {c:.0} °C"))
                                .unwrap_or_default(),
                        );
                    } else {
                        badge_pill(ui, "SENSOR N/A", p.text_dim);
                    }
                });
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn selector_tile(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    title: &str,
    sub: &str,
    color: Color32,
    hist: &LogSeriesSnapshot,
    max_v: Option<f32>,
    selected: bool,
    style: GraphStyle,
    axis: TimeAxisMode,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 54.0), Sense::click());
    let painter = ui.painter_at(rect);
    let bg = if selected {
        p.row_selected
    } else if resp.hovered() {
        p.card_hover
    } else {
        p.card
    };
    painter.rect_filled(rect, Rounding::same(6.0), bg);
    painter.rect_stroke(
        rect,
        Rounding::same(6.0),
        Stroke::new(if selected { 1.5 } else { 1.0_f32 }, if selected { color } else { p.border }),
    );

    let spark_r = Rect::from_min_size(rect.min + Vec2::new(7.0, 8.0), Vec2::new(52.0, 38.0));
    painter.rect_filled(spark_r, Rounding::same(3.0), p.chart_bg);
    painter.rect_stroke(spark_r, Rounding::same(3.0), Stroke::new(1.0_f32, with_alpha(color, 120)));
    paint_sparkline_log(
        &painter,
        spark_r.shrink(2.0),
        hist,
        color,
        max_v,
        p.crt_glow,
        p.is_light,
        style,
        axis,
        TMOG_LINEAR_SPAN_SECS,
        TMOG_MIN_LOG_SPAN_SECS,
        TMOG_LOG_KNEE_SECS,
    );

    let tx = spark_r.max.x + 8.0;
    painter.text(
        Pos2::new(tx, rect.min.y + 11.0),
        Align2::LEFT_TOP,
        title,
        prop(11.5),
        p.text,
    );
    painter.text(
        Pos2::new(tx, rect.min.y + 28.0),
        Align2::LEFT_TOP,
        sub,
        mono(9.5),
        p.text_muted,
    );
    resp.clicked()
}

fn stat_box(ui: &mut egui::Ui, p: &ThemePalette, label: &str, val: &str, color: Color32) {
    let lg = ui
        .painter()
        .layout_no_wrap(label.to_uppercase(), prop(8.8), p.text_dim);
    let vg = ui
        .painter()
        .layout_no_wrap(val.to_string(), mono(12.8), color);
    let pad_x = 10.0_f32;
    let pad_y = 5.5_f32;
    let gap = 1.5_f32;
    let w = (lg.size().x.max(vg.size().x) + pad_x * 2.0).max(62.0);
    let h = lg.size().y + vg.size().y + pad_y * 2.0 + gap;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(5.0), p.card_alt);
    painter.rect_stroke(rect, Rounding::same(5.0), Stroke::new(1.0_f32, p.border));
    let lx = rect.min.x + pad_x;
    let ly = rect.min.y + pad_y;
    let lh = lg.size().y;
    painter.galley(Pos2::new(lx, ly), lg, p.text_dim);
    painter.galley(Pos2::new(lx, ly + lh + gap), vg, color);
}
