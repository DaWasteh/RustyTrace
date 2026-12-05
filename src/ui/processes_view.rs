//! TMOG-style Precision Process Manager (Persistent Identity + Flat / Tree / Grouped + Inspector Drawer).
use crate::platform::{CoreKind, ProcessPriority};
use crate::telemetry::{HubCommand, ProcessIdentity, RichProcess, TelemetryHub, TelemetrySnapshot};
use crate::types::{GraphStyle, TimeAxisMode};
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate_compact, format_uptime, graph_style_picker,
    heat_bar_cell, paint_sparkline_log, TMOG_LINEAR_SPAN_SECS, TMOG_LOG_KNEE_SECS,
    TMOG_MIN_LOG_SPAN_SECS,
};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::{quick_block_row, OpenRuleRequest};
use eframe::egui::{self, Rounding, Stroke, Vec2};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcViewMode {
    Flat,
    Tree,
    Grouped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSortCol {
    Name,
    Pid,
    Cpu,
    Memory,
    Disk,
    NetRate,
    NetTotal,
    Conns,
    Uptime,
}

pub struct AffinityModal {
    pub pid: u32,
    pub name: String,
    pub mask: u64,
    pub sys_mask: u64,
}

pub struct ProcessesViewState {
    pub mode: ProcViewMode,
    pub search: String,
    pub network_only: bool,
    pub sort_col: ProcSortCol,
    pub sort_asc: bool,
    pub selected: Option<ProcessIdentity>,
    pub cached_priority: Option<(u32, Option<ProcessPriority>)>,
    pub confirm_kill_pid: Option<u32>,
    pub confirm_tree_pid: Option<u32>,
    pub affinity_modal: Option<AffinityModal>,
}

impl Default for ProcessesViewState {
    fn default() -> Self {
        Self {
            mode: ProcViewMode::Flat,
            search: String::new(),
            network_only: false,
            sort_col: ProcSortCol::Cpu,
            sort_asc: false,
            selected: None,
            cached_priority: None,
            confirm_kill_pid: None,
            confirm_tree_pid: None,
            affinity_modal: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ProcessesViewState,
    kill_existing: bool,
    graph_style: &mut GraphStyle,
    time_axis: TimeAxisMode,
    open_run_dialog: &mut bool,
) -> (Option<OpenRuleRequest>, bool) {
    let mut open_rule = None;
    let mut style_changed = false;

    // Toolbar + TMOG Self-Monitoring pill
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.search)
                    .hint_text("Search name, PID, path, user, cmdline...")
                    .desired_width(250.0),
            );
            if !state.search.is_empty() && ui.small_button("×").clicked() {
                state.search.clear();
            }
            ui.separator();
            ui.selectable_value(&mut state.mode, ProcViewMode::Flat, "Flat");
            ui.selectable_value(&mut state.mode, ProcViewMode::Tree, "Tree");
            ui.selectable_value(&mut state.mode, ProcViewMode::Grouped, "Grouped");
            ui.separator();
            ui.checkbox(&mut state.network_only, "With Network");

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Run Task...")
                    .on_hover_text("Neuen Prozess / Befehl starten (Ctrl+Shift+R)")
                    .clicked()
                {
                    *open_run_dialog = true;
                }
                badge_pill(
                    ui,
                    &format!(
                        "Self: {:.1}% CPU · {}",
                        snap.self_usage.cpu_pct,
                        format_bytes(snap.self_usage.memory_bytes)
                    ),
                    p.cyan,
                );
                ui.label(
                    egui::RichText::new(format!("{} processes", snap.processes.len()))
                        .font(mono(10.5))
                        .color(p.text_muted),
                );
            });
        });
    });

    ui.add_space(6.0);

    let q = state.search.trim().to_lowercase();
    let mut filtered: Vec<&RichProcess> = snap
        .processes
        .iter()
        .filter(|pr| {
            if state.network_only
                && pr.active_connections == 0
                && pr.net_sent_total + pr.net_recv_total == 0
            {
                return false;
            }
            if !q.is_empty() {
                return pr.name.to_lowercase().contains(&q)
                    || pr.pid.to_string().contains(&q)
                    || pr.exe_path.to_lowercase().contains(&q)
                    || pr.user.to_lowercase().contains(&q)
                    || pr.cmdline.to_lowercase().contains(&q);
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| {
        let ord = match state.sort_col {
            ProcSortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            ProcSortCol::Pid => a.pid.cmp(&b.pid),
            ProcSortCol::Cpu => a
                .cpu_pct
                .partial_cmp(&b.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::Memory => a.memory_bytes.cmp(&b.memory_bytes),
            ProcSortCol::Disk => (a.disk_read_bps + a.disk_write_bps)
                .partial_cmp(&(b.disk_read_bps + b.disk_write_bps))
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::NetRate => (a.net_tx_bps + a.net_rx_bps)
                .partial_cmp(&(b.net_tx_bps + b.net_rx_bps))
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::NetTotal => {
                (a.net_sent_total + a.net_recv_total).cmp(&(b.net_sent_total + b.net_recv_total))
            }
            ProcSortCol::Conns => a.active_connections.cmp(&b.active_connections),
            ProcSortCol::Uptime => a.run_time_secs.cmp(&b.run_time_secs),
        };
        if state.sort_asc { ord } else { ord.reverse() }
    });

    // Build flattened display list (Tree mode preserves full ancestor chain even while searching!)
    let tree_rows: Vec<(usize, &RichProcess)> = if state.mode == ProcViewMode::Tree {
        if q.is_empty() {
            build_process_tree(&filtered)
        } else {
            let by_pid: HashMap<u32, &RichProcess> =
                snap.processes.iter().map(|pr| (pr.pid, pr)).collect();
            let mut keep: HashSet<u32> = HashSet::new();
            for pr in &filtered {
                let mut cur = Some(pr.pid);
                let mut hops = 0usize;
                while let Some(pid) = cur {
                    if !keep.insert(pid) || hops > 64 {
                        break;
                    }
                    hops += 1;
                    cur = by_pid.get(&pid).and_then(|node| node.parent_pid);
                }
            }
            let with_ancestors: Vec<&RichProcess> = snap
                .processes
                .iter()
                .filter(|pr| keep.contains(&pr.pid))
                .collect();
            build_process_tree(&with_ancestors)
        }
    } else {
        filtered.iter().map(|&pr| (0, pr)).collect()
    };

    let selected_proc = state
        .selected
        .and_then(|id| snap.processes.iter().find(|pr| pr.identity == id));
    let inspector_w = if selected_proc.is_some() { 330.0 } else { 0.0 };
    let total_w = ui.available_width();
    let table_w = (total_w - inspector_w - if inspector_w > 0.0 { 10.0 } else { 0.0 }).max(320.0);
    let view_h = ui.available_height().max(260.0);

    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(table_w);
            if state.mode == ProcViewMode::Grouped {
                render_grouped_processes(ui, p, &filtered, state, view_h);
            } else {
                render_flat_or_tree(ui, p, &tree_rows, snap.ram_total_bytes, state, view_h);
            }
        });

        if let Some(proc_) = selected_proc {
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.set_width(inspector_w);
                let (req, chg) = render_inspector(
                    ui,
                    p,
                    proc_,
                    snap,
                    hub,
                    state,
                    kill_existing,
                    view_h,
                    graph_style,
                    time_axis,
                );
                open_rule = req;
                style_changed = chg;
            });
        }
    });

    draw_affinity_modal(ctx, p, snap, hub, state);
    (open_rule, style_changed)
}

fn render_flat_or_tree(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[(usize, &RichProcess)],
    ram_total: u64,
    state: &mut ProcessesViewState,
    view_h: f32,
) {
    let ram_div = ram_total.max(1) as f32;
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            // Header
            egui::Frame::none()
                .fill(p.header_bg)
                .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        psort(ui, p, state, ProcSortCol::Name, "Process", 195.0);
                        psort(ui, p, state, ProcSortCol::Pid, "PID", 54.0);
                        psort(ui, p, state, ProcSortCol::Cpu, "CPU %", 68.0);
                        psort(ui, p, state, ProcSortCol::Memory, "Memory", 82.0);
                        psort(ui, p, state, ProcSortCol::Disk, "Disk R/W", 76.0);
                        psort(ui, p, state, ProcSortCol::NetRate, "Net ↑/↓", 84.0);
                        psort(ui, p, state, ProcSortCol::NetTotal, "Net Total", 72.0);
                        psort(ui, p, state, ProcSortCol::Conns, "Conns", 48.0);
                        psort(ui, p, state, ProcSortCol::Uptime, "Uptime", 68.0);
                        ui.label(
                            egui::RichText::new("User / State")
                                .font(mono(10.0))
                                .color(p.text_muted),
                        );
                    });
                });

            let row_h = 24.0;
            egui::ScrollArea::both()
                .max_height((view_h - 32.0).max(180.0))
                .auto_shrink([false, false])
                .show_rows(ui, row_h, rows.len(), |ui, range| {
                    for i in range {
                        let (depth, pr) = rows[i];
                        let is_sel = state.selected == Some(pr.identity);
                        let base_row = p.row_bg(is_sel, false, i % 2 == 1);
                        let bg = if pr.is_self && !is_sel {
                            crate::ui::theme::blend_over(
                                with_alpha(p.cyan, if p.is_light { 22 } else { 24 }),
                                base_row,
                            )
                        } else if pr.has_block_rule && !is_sel {
                            crate::ui::theme::blend_over(
                                with_alpha(p.red, if p.is_light { 18 } else { 24 }),
                                base_row,
                            )
                        } else {
                            base_row
                        };

                        let resp = egui::Frame::none()
                            .fill(bg)
                            .inner_margin(egui::Margin::symmetric(8.0, 1.5))
                            .show(ui, |ui| {
                                ui.set_min_height(row_h - 3.0);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;

                                    // Name with optional tree indent
                                    let indent = "  ".repeat(depth.min(6));
                                    let prefix = if depth > 0 { "└ " } else { "" };
                                    let name_col = if pr.has_block_rule {
                                        p.red
                                    } else if pr.is_self {
                                        p.cyan
                                    } else {
                                        p.text
                                    };
                                    let label_text = format!("{indent}{prefix}{}", pr.name);
                                    let nresp = ui.add_sized(
                                        [195.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(label_text)
                                                .size(11.5)
                                                .color(name_col),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if nresp.clicked() {
                                        state.selected = Some(pr.identity);
                                        state.confirm_kill_pid = None;
                                    }

                                    // PID
                                    ui.add_sized(
                                        [54.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(pr.pid.to_string())
                                                .font(mono(10.5))
                                                .color(p.text_muted),
                                        ),
                                    );

                                    // CPU heat bar
                                    heat_bar_cell(
                                        ui,
                                        p,
                                        68.0,
                                        18.0,
                                        pr.cpu_pct / 100.0,
                                        p.heat_color(pr.cpu_pct),
                                        &format!("{:.1}%", pr.cpu_pct),
                                    );

                                    // Memory heat bar
                                    heat_bar_cell(
                                        ui,
                                        p,
                                        82.0,
                                        18.0,
                                        (pr.memory_bytes as f32 / ram_div) * 3.0,
                                        p.purple,
                                        &format_bytes(pr.memory_bytes),
                                    );

                                    // Disk R/W
                                    let drw = pr.disk_read_bps + pr.disk_write_bps;
                                    ui.add_sized(
                                        [76.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(if drw > 1.0 {
                                                format_rate_compact(drw)
                                            } else {
                                                "—".to_string()
                                            })
                                            .font(mono(10.0))
                                            .color(if drw > 50_000.0 {
                                                p.amber
                                            } else {
                                                p.text_dim
                                            }),
                                        ),
                                    );

                                    // Net rate
                                    let nr = pr.net_tx_bps + pr.net_rx_bps;
                                    ui.add_sized(
                                        [84.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(if nr > 1.0 {
                                                format_rate_compact(nr)
                                            } else {
                                                "—".to_string()
                                            })
                                            .font(mono(10.0))
                                            .color(if nr > 1024.0 { p.green } else { p.text_dim }),
                                        ),
                                    );

                                    // Net total
                                    let nt = pr.net_sent_total + pr.net_recv_total;
                                    ui.add_sized(
                                        [72.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(if nt > 0 {
                                                format_bytes(nt)
                                            } else {
                                                "—".to_string()
                                            })
                                            .font(mono(10.0))
                                            .color(p.text_muted),
                                        ),
                                    );

                                    // Conns
                                    ui.add_sized(
                                        [48.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(if pr.active_connections > 0 {
                                                format!(
                                                    "{} ({})",
                                                    pr.active_connections, pr.unique_remote_ips
                                                )
                                            } else {
                                                "—".to_string()
                                            })
                                            .font(mono(10.0))
                                            .color(if pr.active_connections > 0 {
                                                p.accent
                                            } else {
                                                p.text_dim
                                            }),
                                        ),
                                    );

                                    // Uptime (0 = protected/unknown start time)
                                    let up_str = if pr.run_time_secs > 0 {
                                        format_uptime(pr.run_time_secs)
                                    } else {
                                        "—".to_string()
                                    };
                                    ui.add_sized(
                                        [68.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(up_str)
                                                .font(mono(9.5))
                                                .color(p.text_dim),
                                        ),
                                    );

                                    // User / Status
                                    let tag = if !pr.user.is_empty() {
                                        pr.user.as_str()
                                    } else {
                                        pr.status.as_str()
                                    };
                                    ui.label(
                                        egui::RichText::new(tag)
                                            .size(10.5)
                                            .color(p.text_muted),
                                    );
                                    if pr.has_block_rule {
                                        badge_pill(ui, "BLK", p.red);
                                    }
                                });
                            })
                            .response;
                        if resp.interact(egui::Sense::click()).clicked() {
                            state.selected = Some(pr.identity);
                            state.confirm_kill_pid = None;
                        }
                    }
                });
        });
}

fn render_grouped_processes(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[&RichProcess],
    state: &mut ProcessesViewState,
    view_h: f32,
) {
    let mut map: HashMap<String, Vec<&RichProcess>> = HashMap::new();
    for &pr in rows {
        map.entry(pr.name.clone()).or_default().push(pr);
    }
    let mut groups: Vec<(String, Vec<&RichProcess>, f32, u64, usize)> = map
        .into_iter()
        .map(|(name, list)| {
            let cpu: f32 = list.iter().map(|x| x.cpu_pct).sum();
            let mem: u64 = list.iter().map(|x| x.memory_bytes).sum();
            let conns: usize = list.iter().map(|x| x.active_connections).sum();
            (name, list, cpu, mem, conns)
        })
        .collect();
    groups.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.3.cmp(&a.3))
    });

    p.card_frame_compact().show(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height((view_h - 16.0).max(180.0))
            .show(ui, |ui| {
                for (name, list, cpu, mem, conns) in groups {
                    let hdr = format!(
                        "{name} ({})   —   CPU {cpu:.1}%   ·   RAM {}   ·   {conns} conn(s)",
                        list.len(),
                        format_bytes(mem)
                    );
                    egui::CollapsingHeader::new(egui::RichText::new(hdr).size(11.5).strong())
                        .id_salt(("pgrp", &name))
                        .show(ui, |ui| {
                            for pr in list {
                                ui.horizontal(|ui| {
                                    if ui
                                        .selectable_label(
                                            state.selected == Some(pr.identity),
                                            format!(
                                                "PID {}   ·   {:.1}% CPU   ·   {}   ·   {} conn",
                                                pr.pid,
                                                pr.cpu_pct,
                                                format_bytes(pr.memory_bytes),
                                                pr.active_connections
                                            ),
                                        )
                                        .clicked()
                                    {
                                        state.selected = Some(pr.identity);
                                    }
                                });
                            }
                        });
                }
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_inspector(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    pr: &RichProcess,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ProcessesViewState,
    kill_existing: bool,
    view_h: f32,
    graph_style: &mut GraphStyle,
    time_axis: TimeAxisMode,
) -> (Option<OpenRuleRequest>, bool) {
    let mut open_rule = None;
    let mut style_changed = false;

    // Lazy priority fetch when selection changes
    if state.cached_priority.map(|(pid, _)| pid) != Some(pr.pid) {
        state.cached_priority = Some((pr.pid, crate::platform::get_process_priority(pr.pid)));
    }
    let cur_prio = state.cached_priority.and_then(|(_, pr_)| pr_);

    p.card_frame().show(ui, |ui| {
        ui.set_min_height((view_h - 24.0).max(200.0));
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("PROCESS INSPECTOR")
                    .font(mono(10.5))
                    .strong()
                    .color(p.accent),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("×").clicked() {
                    state.selected = None;
                }
            });
        });
        ui.separator();

        egui::ScrollArea::vertical()
            .max_height((view_h - 68.0).max(160.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new(&pr.name).size(15.5).strong());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "PID {}  ·  StartID {}  ·  {}",
                            pr.pid, pr.identity.start_time, pr.status
                        ))
                        .font(mono(9.5))
                        .color(p.text_muted),
                    );
                    if pr.status == "Suspended" {
                        badge_pill(ui, "SUSPENDED", p.amber);
                    }
                });
                if !pr.exe_path.is_empty() {
                    ui.add_space(3.0);
                    ui.label(
                        egui::RichText::new(&pr.exe_path)
                            .font(mono(9.5))
                            .color(p.text_dim),
                    );
                }

                ui.add_space(6.0);

                // Mini CPU & Network Sparklines + per-view Graph Style picker
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Live Sparklines")
                            .size(9.5)
                            .color(p.text_dim),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if graph_style_picker(
                            ui,
                            "proc_graph_style_cb",
                            graph_style,
                            GraphStyle::TmogOscilloscope,
                            86.0,
                        ) {
                            style_changed = true;
                        }
                    });
                });
                ui.add_space(2.0);
                let style = *graph_style;
                ui.horizontal(|ui| {
                    let sw = 140.0;
                    let (r1, _) = ui.allocate_exact_size(Vec2::new(sw, 40.0), egui::Sense::hover());
                    ui.painter().rect_filled(r1, 4.0, p.chart_bg);
                    ui.painter().rect_stroke(r1, 4.0, Stroke::new(1.0_f32, p.border));
                    paint_sparkline_log(
                        ui.painter(),
                        r1.shrink(3.0),
                        &pr.cpu_log,
                        p.accent,
                        Some(100.0),
                        p.crt_glow,
                        p.is_light,
                        style,
                        time_axis,
                        TMOG_LINEAR_SPAN_SECS,
                        TMOG_MIN_LOG_SPAN_SECS,
                        TMOG_LOG_KNEE_SECS,
                    );
                    ui.painter().text(
                        r1.min + Vec2::new(5.0, 3.0),
                        egui::Align2::LEFT_TOP,
                        format!("CPU {:.1}%", pr.cpu_pct),
                        mono(9.0),
                        p.text,
                    );

                    let (r2, _) = ui.allocate_exact_size(Vec2::new(sw, 40.0), egui::Sense::hover());
                    ui.painter().rect_filled(r2, 4.0, p.chart_bg);
                    ui.painter().rect_stroke(r2, 4.0, Stroke::new(1.0_f32, p.border));
                    paint_sparkline_log(
                        ui.painter(),
                        r2.shrink(3.0),
                        &pr.net_log,
                        p.green,
                        None,
                        p.crt_glow,
                        p.is_light,
                        style,
                        time_axis,
                        TMOG_LINEAR_SPAN_SECS,
                        TMOG_MIN_LOG_SPAN_SECS,
                        TMOG_LOG_KNEE_SECS,
                    );
                    ui.painter().text(
                        r2.min + Vec2::new(5.0, 3.0),
                        egui::Align2::LEFT_TOP,
                        format!("NET {}", format_rate_compact(pr.net_tx_bps + pr.net_rx_bps)),
                        mono(9.0),
                        p.text,
                    );
                });

                ui.add_space(6.0);
                egui::Grid::new("proc_insp_grid")
                    .num_columns(2)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        kv(ui, p, "Physical RAM", &format_bytes(pr.memory_bytes));
                        kv(ui, p, "Virtual Mem", &format_bytes(pr.virtual_memory_bytes));
                        kv(
                            ui,
                            p,
                            "Disk Total",
                            &format!(
                                "R {} / W {}",
                                format_bytes(pr.disk_read_total),
                                format_bytes(pr.disk_write_total)
                            ),
                        );
                        kv(
                            ui,
                            p,
                            "Net Total",
                            &format!(
                                "↑ {} / ↓ {}",
                                format_bytes(pr.net_sent_total),
                                format_bytes(pr.net_recv_total)
                            ),
                        );
                        kv(ui, p, "Uptime", &format_uptime(pr.run_time_secs));
                        kv(
                            ui,
                            p,
                            "Parent PID",
                            &pr.parent_pid
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "—".into()),
                        );
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.label(egui::RichText::new("Process Controls").strong().size(11.5));
                ui.add_space(3.0);

                ui.horizontal_wrapped(|ui| {
                    if !pr.is_self {
                        if state.confirm_kill_pid == Some(pr.pid) {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Confirm Kill")
                                            .size(10.5)
                                            .color(crate::ui::theme::best_text_on(p.red))
                                            .strong(),
                                    )
                                    .fill(p.red),
                                )
                                .clicked()
                            {
                                hub.send(HubCommand::ProcessTerminate {
                                    pid: pr.pid,
                                    force: true,
                                });
                                state.confirm_kill_pid = None;
                            }
                            if ui.small_button("Cancel").clicked() {
                                state.confirm_kill_pid = None;
                            }
                        } else if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("End Task").size(10.5).color(p.red),
                                ),
                            )
                            .clicked()
                        {
                            state.confirm_kill_pid = Some(pr.pid);
                            state.confirm_tree_pid = None;
                        }
                        if state.confirm_tree_pid == Some(pr.pid) {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Confirm Tree")
                                            .size(10.5)
                                            .color(crate::ui::theme::best_text_on(p.red))
                                            .strong(),
                                    )
                                    .fill(p.red),
                                )
                                .clicked()
                            {
                                hub.send(HubCommand::ProcessTerminateTree { pid: pr.pid });
                                state.confirm_tree_pid = None;
                            }
                            if ui.small_button("Cancel").clicked() {
                                state.confirm_tree_pid = None;
                            }
                        } else if ui
                            .small_button("End Tree")
                            .on_hover_text("Prozess und alle Kindprozesse rekursiv beenden")
                            .clicked()
                        {
                            state.confirm_tree_pid = Some(pr.pid);
                            state.confirm_kill_pid = None;
                        }
                        if pr.status == "Suspended" {
                            if ui.small_button("Resume").clicked() {
                                hub.send(HubCommand::ProcessSuspend {
                                    pid: pr.pid,
                                    suspend: false,
                                });
                            }
                        } else if ui.small_button("Suspend").clicked() {
                            hub.send(HubCommand::ProcessSuspend {
                                pid: pr.pid,
                                suspend: true,
                            });
                        }
                    }
                    if !pr.exe_path.is_empty() && ui.small_button("Open Folder").clicked() {
                        let _ = crate::platform::open_file_location(&pr.exe_path);
                    }
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Priority:").size(10.5).color(p.text_muted));
                    egui::ComboBox::from_id_salt("proc_prio_cb")
                        .selected_text(cur_prio.map(|x| x.label()).unwrap_or("Unknown"))
                        .width(105.0)
                        .show_ui(ui, |ui| {
                            for &prio in ProcessPriority::ALL {
                                if ui.selectable_label(cur_prio == Some(prio), prio.label()).clicked()
                                {
                                    hub.send(HubCommand::ProcessSetPriority {
                                        pid: pr.pid,
                                        priority: prio,
                                    });
                                    state.cached_priority = Some((pr.pid, Some(prio)));
                                }
                            }
                        });
                    if ui
                        .small_button("Affinity...")
                        .on_hover_text("CPU-Kern-Affinität (P/E-Cores) festlegen")
                        .clicked()
                    {
                        if let Some((pm, sm)) = crate::platform::get_process_affinity(pr.pid) {
                            state.affinity_modal = Some(AffinityModal {
                                pid: pr.pid,
                                name: pr.name.clone(),
                                mask: pm,
                                sys_mask: sm,
                            });
                        } else {
                            let n = snap.hardware.cpu_logical_cores.min(64);
                            let all = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
                            state.affinity_modal = Some(AffinityModal {
                                pid: pr.pid,
                                name: pr.name.clone(),
                                mask: all,
                                sys_mask: all,
                            });
                        }
                    }
                    #[cfg(windows)]
                    if !pr.is_self {
                        if ui
                            .small_button("EcoQoS On")
                            .on_hover_text("Windows Efficiency Mode (EcoQoS + Idle Priority) aktivieren")
                            .clicked()
                        {
                            hub.send(HubCommand::ProcessSetEfficiency {
                                pid: pr.pid,
                                enabled: true,
                            });
                            state.cached_priority = Some((pr.pid, Some(ProcessPriority::Idle)));
                        }
                        if ui
                            .small_button("Eco Off")
                            .on_hover_text("Efficiency Mode deaktivieren (Normal QoS)")
                            .clicked()
                        {
                            hub.send(HubCommand::ProcessSetEfficiency {
                                pid: pr.pid,
                                enabled: false,
                            });
                            state.cached_priority = Some((pr.pid, Some(ProcessPriority::Normal)));
                        }
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.label(egui::RichText::new("Block Entire Application").strong().size(11.5));
                let apath = if pr.exe_path.is_empty() {
                    pr.name.as_str()
                } else {
                    pr.exe_path.as_str()
                };
                quick_block_row(ui, p, hub, apath, &pr.name, None, kill_existing);

                ui.add_space(8.0);
                ui.separator();
                let my_conns: Vec<_> = snap
                    .connections
                    .iter()
                    .filter(|c| c.pid == pr.pid && c.active && !c.state.is_listening() && c.remote_port != 0)
                    .collect();
                ui.label(
                    egui::RichText::new(format!("Active Connections ({})", my_conns.len()))
                        .strong()
                        .size(11.5),
                );
                if my_conns.is_empty() {
                    ui.label(
                        egui::RichText::new("No active outbound/inbound sockets.")
                            .size(10.5)
                            .color(p.text_dim),
                    );
                } else {
                    for c in my_conns.iter().take(25) {
                        ui.add_space(3.0);
                        egui::Frame::none()
                            .fill(p.card_alt)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .rounding(Rounding::same(4.0))
                            .inner_margin(5.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}:{} ({})",
                                            c.remote_ip, c.remote_port, c.protocol
                                        ))
                                        .font(mono(10.0)),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Rule").clicked() {
                                                open_rule = Some(OpenRuleRequest {
                                                    process_path: apath.to_string(),
                                                    process_name: pr.name.clone(),
                                                    remote_ip: Some(c.remote_ip.clone()),
                                                    remote_domain: c.remote_domain.clone(),
                                                    remote_port: Some(c.remote_port),
                                                });
                                            }
                                        },
                                    );
                                });
                                if let Some(ref d) = c.remote_domain {
                                    ui.label(egui::RichText::new(d).font(mono(9.5)).color(p.cyan));
                                }
                                quick_block_row(
                                    ui,
                                    p,
                                    hub,
                                    apath,
                                    &pr.name,
                                    Some(&c.remote_ip),
                                    kill_existing,
                                );
                            });
                    }
                }

                if !pr.cmdline.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.collapsing("Command Line", |ui| {
                        if ui.small_button("Copy").clicked() {
                            ui.output_mut(|o| o.copied_text = pr.cmdline.clone());
                        }
                        ui.label(
                            egui::RichText::new(&pr.cmdline)
                                .font(mono(9.0))
                                .color(p.text_muted),
                        );
                    });
                }
            });
    });

    (open_rule, style_changed)
}

fn kv(ui: &mut egui::Ui, p: &ThemePalette, k: &str, v: &str) {
    ui.label(egui::RichText::new(k).size(10.5).color(p.text_muted));
    ui.label(egui::RichText::new(v).font(mono(10.5)).color(p.text));
    ui.end_row();
}

fn psort(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut ProcessesViewState,
    col: ProcSortCol,
    label: &str,
    width: f32,
) {
    let active = state.sort_col == col;
    let text = if active {
        format!("{label} {}", if state.sort_asc { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    if ui
        .add_sized(
            [width, 18.0],
            egui::Button::new(
                egui::RichText::new(text)
                    .font(mono(10.0))
                    .color(if active { p.accent } else { p.text_muted }),
            )
            .frame(false),
        )
        .clicked()
    {
        if active {
            state.sort_asc = !state.sort_asc;
        } else {
            state.sort_col = col;
            state.sort_asc = matches!(col, ProcSortCol::Name | ProcSortCol::Pid);
        }
    }
}

fn build_process_tree<'a>(procs: &[&'a RichProcess]) -> Vec<(usize, &'a RichProcess)> {
    let present: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
    let mut children: HashMap<u32, Vec<&'a RichProcess>> = HashMap::new();
    let mut roots: Vec<&'a RichProcess> = Vec::new();
    for &pr in procs {
        match pr.parent_pid {
            Some(ppid) if ppid != pr.pid && present.contains(&ppid) => {
                children.entry(ppid).or_default().push(pr);
            }
            _ => roots.push(pr),
        }
    }
    let mut out = Vec::with_capacity(procs.len());
    let mut visited = HashSet::new();
    fn dfs<'a>(
        node: &'a RichProcess,
        depth: usize,
        children: &HashMap<u32, Vec<&'a RichProcess>>,
        visited: &mut HashSet<u32>,
        out: &mut Vec<(usize, &'a RichProcess)>,
    ) {
        if !visited.insert(node.pid) || depth > 64 {
            return;
        }
        out.push((depth, node));
        if let Some(kids) = children.get(&node.pid) {
            for &k in kids {
                dfs(k, depth + 1, children, visited, out);
            }
        }
    }
    for r in roots {
        dfs(r, 0, &children, &mut visited, &mut out);
    }
    out
}

fn draw_affinity_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ProcessesViewState,
) {
    let Some(mut modal) = state.affinity_modal.take() else {
        return;
    };
    let mut keep_open = true;
    let mut cancel = false;
    let mut apply = false;
    let max_cores = snap.hardware.cpu_logical_cores.clamp(1, 64);

    egui::Window::new(format!("CPU Affinity — {} (PID {})", modal.name, modal.pid))
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .min_width(360.0)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("All Cores").clicked() {
                    modal.mask = modal.sys_mask;
                }
                if snap.hardware.p_core_count > 0 && snap.hardware.e_core_count > 0 {
                    if ui.small_button("P-Cores Only").clicked() {
                        let mut m = 0u64;
                        for c in 0..max_cores {
                            if snap.core_kinds.get(c) == Some(&CoreKind::Performance) {
                                m |= 1u64 << c;
                            }
                        }
                        if (m & modal.sys_mask) != 0 {
                            modal.mask = m & modal.sys_mask;
                        }
                    }
                    if ui.small_button("E-Cores Only").clicked() {
                        let mut m = 0u64;
                        for c in 0..max_cores {
                            if snap.core_kinds.get(c) == Some(&CoreKind::Efficiency) {
                                m |= 1u64 << c;
                            }
                        }
                        if (m & modal.sys_mask) != 0 {
                            modal.mask = m & modal.sys_mask;
                        }
                    }
                }
            });
            ui.add_space(6.0);
            let cols = if max_cores <= 8 { 4 } else { 6 };
            egui::Grid::new("proc_affinity_grid")
                .num_columns(cols)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    for c in 0..max_cores {
                        let bit = 1u64 << c;
                        let allowed = (modal.sys_mask & bit) != 0;
                        let mut checked = (modal.mask & bit) != 0;
                        let kind = snap
                            .core_kinds
                            .get(c)
                            .copied()
                            .unwrap_or(CoreKind::Standard);
                        let col = if !allowed {
                            p.text_muted
                        } else {
                            match kind {
                                CoreKind::Performance => p.p_core,
                                CoreKind::Efficiency => p.e_core,
                                CoreKind::Standard => p.text,
                            }
                        };
                        let lbl = egui::RichText::new(format!("{}{c}", kind.short_label()))
                            .font(mono(10.0))
                            .color(col);
                        if ui.add_enabled(allowed, egui::Checkbox::new(&mut checked, lbl)).changed()
                        {
                            if checked {
                                modal.mask |= bit;
                            } else {
                                modal.mask &= !bit;
                            }
                        }
                        if (c + 1) % cols == 0 {
                            ui.end_row();
                        }
                    }
                });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(format!("Bitmask: 0x{:X}", modal.mask))
                    .font(mono(9.5))
                    .color(p.text_dim),
            );
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(modal.mask != 0, egui::Button::new("Apply"))
                    .clicked()
                {
                    apply = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if apply && modal.mask != 0 {
        hub.send(HubCommand::ProcessSetAffinity {
            pid: modal.pid,
            mask: modal.mask,
        });
    } else if keep_open && !cancel {
        state.affinity_modal = Some(modal);
    }
}
