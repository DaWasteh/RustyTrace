//! TMOG-style Precision Process Manager (Persistent Identity + Flat / Tree / Grouped + Inspector Drawer).
use crate::core::affinity_rules::{normalize_process_key, AffinityPreset};
use crate::platform::{CoreKind, ProcessPriority};
use crate::telemetry::{HubCommand, ProcessIdentity, RichProcess, TelemetryHub, TelemetrySnapshot};
use crate::tricorder::telemetry::format_cpu_hint;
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
    DiskRead,
    DiskWrite,
    NetRate,
    NetTotal,
    Conns,
    Threads,
    Handles,
    Uptime,
}

#[derive(Default)]
pub struct ProcessesViewAction {
    pub open_rule: Option<OpenRuleRequest>,
    pub style_changed: bool,
    pub goto_connections_filter: Option<String>,
    pub goto_graph_filter: Option<String>,
    pub goto_service_filter: Option<String>,
}

pub struct AffinityModal {
    pub pid: u32,
    pub name: String,
    pub mask: u64,
    pub sys_mask: u64,
    pub disable_smt: bool,
    pub remember_rule: bool,
    pub had_saved_rule: bool,
}

pub struct ProcessesViewState {
    pub mode: ProcViewMode,
    pub search: String,
    pub focus_search: bool,
    pub network_only: bool,
    pub show_threads: bool,
    pub show_handles: bool,
    pub split_disk_rw: bool,
    pub sort_col: ProcSortCol,
    pub sort_asc: bool,
    pub selected: Option<ProcessIdentity>,
    pub cached_priority: Option<(u32, Option<ProcessPriority>)>,
    pub cached_affinity: Option<(u32, Option<(u64, u64)>)>,
    pub confirm_kill_pid: Option<u32>,
    pub confirm_tree_pid: Option<u32>,
    pub affinity_modal: Option<AffinityModal>,
    pub status_msg: Option<(bool, String)>,
}

impl Default for ProcessesViewState {
    fn default() -> Self {
        Self {
            mode: ProcViewMode::Flat,
            search: String::new(),
            focus_search: false,
            network_only: false,
            show_threads: true,
            show_handles: true,
            split_disk_rw: false,
            sort_col: ProcSortCol::Cpu,
            sort_asc: false,
            selected: None,
            cached_priority: None,
            cached_affinity: None,
            confirm_kill_pid: None,
            confirm_tree_pid: None,
            affinity_modal: None,
            status_msg: None,
        }
    }
}

/// Open the CPU Affinity & SMT modal initialized with the target process's live mask
/// and any saved auto-apply affinity rule.
pub fn open_affinity_modal(
    pid: u32,
    name: &str,
    snap: &TelemetrySnapshot,
    state: &mut ProcessesViewState,
) {
    let topo = &snap.cpu_topology;
    let (pm, sm) = crate::platform::get_process_affinity(pid).unwrap_or_else(|| {
        let all = topo.all_logical_mask();
        (all, all)
    });
    let key = normalize_process_key(name);
    let had_saved_rule = snap
        .affinity_rules
        .iter()
        .any(|r| r.process_key == key && r.enabled);
    let has_smt = (topo.smt_sibling_mask() & sm) != 0;
    let disable_smt = has_smt && (pm & topo.smt_sibling_mask()) == 0;
    state.affinity_modal = Some(AffinityModal {
        pid,
        name: name.to_string(),
        mask: pm,
        sys_mask: sm,
        disable_smt,
        remember_rule: had_saved_rule,
        had_saved_rule,
    });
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
) -> ProcessesViewAction {
    let mut actions = ProcessesViewAction::default();

    // Multi-term search & sorting prepared early so toolbar Export CSV exports filtered rows
    let terms: Vec<String> = state
        .search
        .split_whitespace()
        .map(|s| s.to_lowercase())
        .collect();
    let q = state.search.trim().to_lowercase();

    // Toolbar + TMOG Self-Monitoring pill
    let mut do_export_csv = false;
    p.card_frame_compact().show(ui, |ui| {
        let hung_cnt = snap.processes.iter().filter(|pr| pr.is_hung).count();
        let right_needed = 420.0 + if hung_cnt > 0 { 72.0 } else { 0.0 };
        let self_label = format!(
            "Self: {:.1}% CPU · {}",
            snap.self_usage.cpu_pct,
            format_bytes(snap.self_usage.memory_bytes)
        );
        let proc_cnt_label = format!("{} procs", snap.processes.len());
        let mut drew_right_inline = false;

        ui.horizontal_wrapped(|ui| {
            let search_w = if snap.affinity_rules.is_empty() {
                230.0
            } else {
                180.0
            };
            let sr = ui.add(
                egui::TextEdit::singleline(&mut state.search)
                    .hint_text("Search name, PID, path, user, cmdline...")
                    .desired_width(search_w),
            );
            if state.focus_search {
                sr.request_focus();
                state.focus_search = false;
            }
            if !state.search.is_empty() && ui.small_button("×").clicked() {
                state.search.clear();
            }
            ui.separator();
            ui.selectable_value(&mut state.mode, ProcViewMode::Flat, "Flat");
            ui.selectable_value(&mut state.mode, ProcViewMode::Tree, "Tree");
            ui.selectable_value(&mut state.mode, ProcViewMode::Grouped, "Grouped");
            ui.separator();
            ui.checkbox(&mut state.network_only, "With Network");
            ui.menu_button(egui::RichText::new("Columns ▼").font(mono(10.0)), |ui| {
                ui.checkbox(&mut state.show_threads, "Threads");
                ui.checkbox(&mut state.show_handles, "Handles / FDs");
                ui.checkbox(&mut state.split_disk_rw, "Split Disk Read / Write");
            });
            if !snap.affinity_rules.is_empty() {
                ui.menu_button(
                    egui::RichText::new(format!("Affinity ({}) ▼", snap.affinity_rules.len()))
                        .font(mono(10.0))
                        .color(p.accent),
                    |ui| {
                        ui.label(
                            egui::RichText::new("Auto-applied when process launches")
                                .size(10.0)
                                .color(p.text_muted),
                        );
                        ui.separator();
                        for r in &snap.affinity_rules {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(&r.display_name).font(mono(10.0)));
                                badge_pill(ui, &r.preset.short_label(&snap.cpu_topology), p.accent);
                                if ui
                                    .small_button("×")
                                    .on_hover_text(format!(
                                        "Remove saved affinity rule for '{}'",
                                        r.display_name
                                    ))
                                    .clicked()
                                {
                                    hub.send(HubCommand::DeleteAffinityRule {
                                        process_name: r.display_name.clone(),
                                    });
                                }
                            });
                        }
                    },
                );
            }

            let remaining_w = (ui.max_rect().right() - ui.next_widget_position().x).max(0.0);
            if remaining_w >= right_needed {
                drew_right_inline = true;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Run Task...")
                        .on_hover_text("Run a new process or command (Ctrl+Shift+R)")
                        .clicked()
                    {
                        *open_run_dialog = true;
                    }
                    if ui
                        .small_button("Export CSV")
                        .on_hover_text("Export filtered process table to CSV")
                        .clicked()
                    {
                        do_export_csv = true;
                    }
                    badge_pill(ui, &self_label, p.cyan);
                    if hung_cnt > 0 {
                        badge_pill(ui, &format!("{hung_cnt} hung"), p.red);
                    }
                    ui.label(
                        egui::RichText::new(&proc_cnt_label)
                            .font(mono(10.5))
                            .color(p.text_muted),
                    );
                });
            }
        });

        if !drew_right_inline {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(&proc_cnt_label)
                        .font(mono(10.5))
                        .color(p.text_muted),
                );
                if hung_cnt > 0 {
                    badge_pill(ui, &format!("{hung_cnt} hung"), p.red);
                }
                badge_pill(ui, &self_label, p.cyan);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Run Task...")
                        .on_hover_text("Run a new process or command (Ctrl+Shift+R)")
                        .clicked()
                    {
                        *open_run_dialog = true;
                    }
                    if ui
                        .small_button("Export CSV")
                        .on_hover_text("Export filtered process table to CSV")
                        .clicked()
                    {
                        do_export_csv = true;
                    }
                });
            });
        }
        if let Some((ok, ref msg)) = state.status_msg.clone() {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(msg)
                        .font(mono(9.5))
                        .color(if ok { p.green } else { p.red }),
                );
                if ui.small_button("×").clicked() {
                    state.status_msg = None;
                }
            });
        }
    });

    ui.add_space(6.0);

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
            if !terms.is_empty() {
                let name_l = pr.name.to_lowercase();
                let pid_s = pr.pid.to_string();
                let path_l = pr.exe_path.to_lowercase();
                let user_l = pr.user.to_lowercase();
                let cmd_l = pr.cmdline.to_lowercase();
                let status_l = if pr.is_hung {
                    "not responding hung".to_string()
                } else {
                    pr.status.to_lowercase()
                };
                return terms.iter().all(|t| {
                    name_l.contains(t)
                        || pid_s.contains(t)
                        || path_l.contains(t)
                        || user_l.contains(t)
                        || cmd_l.contains(t)
                        || status_l.contains(t)
                });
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
            ProcSortCol::DiskRead => a
                .disk_read_bps
                .partial_cmp(&b.disk_read_bps)
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::DiskWrite => a
                .disk_write_bps
                .partial_cmp(&b.disk_write_bps)
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::NetRate => (a.net_tx_bps + a.net_rx_bps)
                .partial_cmp(&(b.net_tx_bps + b.net_rx_bps))
                .unwrap_or(std::cmp::Ordering::Equal),
            ProcSortCol::NetTotal => {
                (a.net_sent_total + a.net_recv_total).cmp(&(b.net_sent_total + b.net_recv_total))
            }
            ProcSortCol::Conns => a.active_connections.cmp(&b.active_connections),
            ProcSortCol::Threads => a.thread_count.cmp(&b.thread_count),
            ProcSortCol::Handles => a.handle_count.cmp(&b.handle_count),
            ProcSortCol::Uptime => a.run_time_secs.cmp(&b.run_time_secs),
        };
        if state.sort_asc { ord } else { ord.reverse() }
    });

    if do_export_csv {
        state.status_msg = match export_processes_csv(&filtered) {
            Ok(path) => Some((true, format!("Exported {} processes to {path}", filtered.len()))),
            Err(e) => Some((false, format!("Export failed: {e}"))),
        };
    }

    // Delete key triggers End Task confirmation on selected process when no text box is focused
    if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Delete)) {
        if let Some(sel) = state.selected {
            if let Some(pr) = snap.processes.iter().find(|pr| pr.identity == sel) {
                if !pr.is_self {
                    state.confirm_kill_pid = Some(pr.pid);
                    state.confirm_tree_pid = None;
                }
            }
        }
    }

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
        ui.allocate_ui_with_layout(
            Vec2::new(table_w, view_h),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_width(table_w);
                ui.set_max_width(table_w);
                if state.mode == ProcViewMode::Grouped {
                    render_grouped_processes(ui, p, &filtered, state, view_h);
                } else {
                    render_flat_or_tree(
                        ui,
                        p,
                        &tree_rows,
                        snap,
                        hub,
                        state,
                        table_w,
                        view_h,
                        &mut actions,
                    );
                }
            },
        );

        if let Some(proc_) = selected_proc {
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.set_width(inspector_w);
                render_inspector(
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
                    &mut actions,
                );
            });
        }
    });

    draw_affinity_modal(ctx, p, snap, hub, state);
    actions
}

#[allow(clippy::too_many_arguments)]
fn render_flat_or_tree(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[(usize, &RichProcess)],
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ProcessesViewState,
    max_w: f32,
    view_h: f32,
    actions: &mut ProcessesViewAction,
) {
    let ram_div = snap.ram_total_bytes.max(1) as f32;
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            let inner_w = (max_w - 2.0).max(260.0);
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            egui::ScrollArea::horizontal()
                .id_salt("proc_flat_h_scroll")
                .max_width(inner_w)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Header (scrolls horizontally in lockstep with rows)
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
                                if state.split_disk_rw {
                                    psort(ui, p, state, ProcSortCol::DiskRead, "Disk R", 66.0);
                                    psort(ui, p, state, ProcSortCol::DiskWrite, "Disk W", 66.0);
                                } else {
                                    psort(ui, p, state, ProcSortCol::Disk, "Disk R/W", 76.0);
                                }
                                psort(ui, p, state, ProcSortCol::NetRate, "Net ↑/↓", 84.0);
                                psort(ui, p, state, ProcSortCol::NetTotal, "Net Total", 72.0);
                                psort(ui, p, state, ProcSortCol::Conns, "Conns", 48.0);
                                if state.show_threads {
                                    psort(ui, p, state, ProcSortCol::Threads, "Thr", 42.0);
                                }
                                if state.show_handles {
                                    psort(ui, p, state, ProcSortCol::Handles, "Hnd", 50.0);
                                }
                                psort(ui, p, state, ProcSortCol::Uptime, "Uptime", 68.0);
                                ui.label(
                                    egui::RichText::new("User / State")
                                        .font(mono(10.0))
                                        .color(p.text_muted),
                                );
                            });
                        });

                    let row_h = 24.0;
                    egui::ScrollArea::vertical()
                        .id_salt("proc_flat_v_scroll")
                        .max_height((view_h - 42.0).max(180.0))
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

                                    // Disk R/W (combined or split)
                                    if state.split_disk_rw {
                                        for (rate, col_hi) in [
                                            (pr.disk_read_bps, p.amber),
                                            (pr.disk_write_bps, p.orange),
                                        ] {
                                            ui.add_sized(
                                                [66.0, 19.0],
                                                egui::Label::new(
                                                    egui::RichText::new(if rate > 1.0 {
                                                        format_rate_compact(rate)
                                                    } else {
                                                        "—".to_string()
                                                    })
                                                    .font(mono(10.0))
                                                    .color(if rate > 50_000.0 {
                                                        col_hi
                                                    } else {
                                                        p.text_dim
                                                    }),
                                                ),
                                            );
                                        }
                                    } else {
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
                                    }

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

                                    // Optional Threads & Handles columns
                                    if state.show_threads {
                                        ui.add_sized(
                                            [42.0, 19.0],
                                            egui::Label::new(
                                                egui::RichText::new(if pr.thread_count > 0 {
                                                    pr.thread_count.to_string()
                                                } else {
                                                    "—".to_string()
                                                })
                                                .font(mono(9.5))
                                                .color(p.text_muted),
                                            ),
                                        );
                                    }
                                    if state.show_handles {
                                        ui.add_sized(
                                            [50.0, 19.0],
                                            egui::Label::new(
                                                egui::RichText::new(if pr.handle_count > 0 {
                                                    pr.handle_count.to_string()
                                                } else {
                                                    "—".to_string()
                                                })
                                                .font(mono(9.5))
                                                .color(if pr.handle_count > 10_000 {
                                                    p.amber
                                                } else {
                                                    p.text_dim
                                                }),
                                            ),
                                        );
                                    }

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
                                    if pr.is_hung {
                                        badge_pill(ui, "NOT RESPONDING", p.red);
                                    }
                                    if pr.status == "Suspended" {
                                        badge_pill(ui, "SUSP", p.amber);
                                    }
                                    if pr.has_block_rule {
                                        badge_pill(ui, "BLK", p.red);
                                    }
                                });
                            })
                            .response;
                        let iresp = resp.interact(egui::Sense::click());
                        if iresp.clicked() {
                            state.selected = Some(pr.identity);
                            state.confirm_kill_pid = None;
                        }
                        iresp.context_menu(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{} (PID {})", pr.name, pr.pid))
                                    .strong()
                                    .size(11.0),
                            );
                            ui.separator();
                            if !pr.is_self {
                                if ui.button("End Task (confirm)").clicked() {
                                    state.selected = Some(pr.identity);
                                    state.confirm_kill_pid = Some(pr.pid);
                                    state.confirm_tree_pid = None;
                                    ui.close_menu();
                                }
                                if ui.button("End Process Tree (confirm)").clicked() {
                                    state.selected = Some(pr.identity);
                                    state.confirm_tree_pid = Some(pr.pid);
                                    state.confirm_kill_pid = None;
                                    ui.close_menu();
                                }
                                let is_susp = pr.status == "Suspended";
                                if ui
                                    .button(if is_susp { "Resume" } else { "Suspend" })
                                    .clicked()
                                {
                                    hub.send(HubCommand::ProcessSuspend {
                                        pid: pr.pid,
                                        suspend: !is_susp,
                                    });
                                    ui.close_menu();
                                }
                                ui.menu_button("Set Priority", |ui| {
                                    for &prio in ProcessPriority::ALL {
                                        if ui.button(prio.label()).clicked() {
                                            hub.send(HubCommand::ProcessSetPriority {
                                                pid: pr.pid,
                                                priority: prio,
                                            });
                                            state.cached_priority = Some((pr.pid, Some(prio)));
                                            ui.close_menu();
                                        }
                                    }
                                });
                                if ui.button("CPU Affinity & SMT...").clicked() {
                                    open_affinity_modal(pr.pid, &pr.name, snap, state);
                                    ui.close_menu();
                                }
                                let topo = &snap.cpu_topology;
                                let smt_lbl = topo.smt_label();
                                let has_smt = topo.has_smt_in_group0();
                                let phys_btn = ui.add_enabled(
                                    has_smt,
                                    egui::Button::new(format!(
                                        "Physical Cores Only (No {smt_lbl})"
                                    )),
                                );
                                if phys_btn
                                    .on_disabled_hover_text(format!(
                                        "All {} core(s) are already physical (no {smt_lbl} threads detected)",
                                        topo.physical_cores
                                    ))
                                    .clicked()
                                {
                                    let sm = crate::platform::get_process_affinity(pr.pid)
                                        .map(|(_, s)| s)
                                        .unwrap_or_else(|| topo.all_logical_mask());
                                    let phys = topo.physical_primary_mask() & sm;
                                    if phys != 0 {
                                        hub.send(HubCommand::ProcessSetAffinity {
                                            pid: pr.pid,
                                            mask: phys,
                                        });
                                        state.cached_affinity = Some((pr.pid, Some((phys, sm))));
                                    }
                                    ui.close_menu();
                                }
                                if ui.button("Reset Affinity (All Cores)").clicked() {
                                    let sm = crate::platform::get_process_affinity(pr.pid)
                                        .map(|(_, s)| s)
                                        .unwrap_or_else(|| topo.all_logical_mask());
                                    if sm != 0 {
                                        hub.send(HubCommand::ProcessSetAffinity {
                                            pid: pr.pid,
                                            mask: sm,
                                        });
                                        state.cached_affinity = Some((pr.pid, Some((sm, sm))));
                                    }
                                    ui.close_menu();
                                }
                                #[cfg(windows)]
                                {
                                    if ui.button("EcoQoS Efficiency Mode On").clicked() {
                                        hub.send(HubCommand::ProcessSetEfficiency {
                                            pid: pr.pid,
                                            enabled: true,
                                        });
                                        ui.close_menu();
                                    }
                                    if ui.button("EcoQoS Efficiency Mode Off").clicked() {
                                        hub.send(HubCommand::ProcessSetEfficiency {
                                            pid: pr.pid,
                                            enabled: false,
                                        });
                                        ui.close_menu();
                                    }
                                }
                                ui.separator();
                            }
                            if ui.button("View in Connections >").clicked() {
                                actions.goto_connections_filter = Some(pr.pid.to_string());
                                ui.close_menu();
                            }
                            if ui.button("View in Traffic Graph >").clicked() {
                                actions.goto_graph_filter = Some(pr.name.clone());
                                ui.close_menu();
                            }
                            if let Some(svc) =
                                snap.services.iter().find(|s| s.pid == Some(pr.pid))
                            {
                                if ui.button(format!("Go to Service ({}) >", svc.name)).clicked() {
                                    actions.goto_service_filter = Some(svc.name.clone());
                                    ui.close_menu();
                                }
                            }
                            if ui.button("Create Firewall Rule...").clicked() {
                                actions.open_rule = Some(OpenRuleRequest {
                                    process_path: if pr.exe_path.is_empty() {
                                        pr.name.clone()
                                    } else {
                                        pr.exe_path.clone()
                                    },
                                    process_name: pr.name.clone(),
                                    remote_ip: None,
                                    remote_domain: None,
                                    remote_port: None,
                                });
                                ui.close_menu();
                            }
                            ui.separator();
                            if !pr.exe_path.is_empty() && ui.button("Open File Location").clicked()
                            {
                                let _ = crate::platform::open_file_location(&pr.exe_path);
                                ui.close_menu();
                            }
                            if ui.button("Copy PID").clicked() {
                                ui.ctx().copy_text(pr.pid.to_string());
                                ui.close_menu();
                            }
                            if !pr.exe_path.is_empty() && ui.button("Copy Exe Path").clicked() {
                                ui.ctx().copy_text(pr.exe_path.clone());
                                ui.close_menu();
                            }
                            if !pr.cmdline.is_empty() && ui.button("Copy Command Line").clicked() {
                                ui.ctx().copy_text(pr.cmdline.clone());
                                ui.close_menu();
                            }
                        });
                    }
                });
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
    actions: &mut ProcessesViewAction,
) {
    // Lazy priority & affinity fetch when selection changes
    if state.cached_priority.map(|(pid, _)| pid) != Some(pr.pid) {
        state.cached_priority = Some((pr.pid, crate::platform::get_process_priority(pr.pid)));
    }
    if state.cached_affinity.map(|(pid, _)| pid) != Some(pr.pid) {
        state.cached_affinity = Some((pr.pid, crate::platform::get_process_affinity(pr.pid)));
    }
    let cur_prio = state.cached_priority.and_then(|(_, pr_)| pr_);
    let cur_aff = state.cached_affinity.and_then(|(_, af)| af);
    let saved_aff_rule = {
        let key = normalize_process_key(&pr.name);
        snap.affinity_rules
            .iter()
            .find(|r| r.process_key == key && r.enabled)
    };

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
                if ui
                    .small_button("Copy Details")
                    .on_hover_text("Copy process summary to clipboard")
                    .clicked()
                {
                    let summary = format!(
                        "Process: {} (PID {})\nUser: {}\nStatus: {}{}\nCPU: {:.1}%\nRAM: {} (Virtual: {})\nThreads: {} | Handles: {}\nDisk Total: R {} / W {}\nNet Total: Tx {} / Rx {} ({} active conns)\nPath: {}\nCmdline: {}",
                        pr.name,
                        pr.pid,
                        pr.user,
                        pr.status,
                        if pr.is_hung { " [NOT RESPONDING]" } else { "" },
                        pr.cpu_pct,
                        format_bytes(pr.memory_bytes),
                        format_bytes(pr.virtual_memory_bytes),
                        pr.thread_count,
                        pr.handle_count,
                        format_bytes(pr.disk_read_total),
                        format_bytes(pr.disk_write_total),
                        format_bytes(pr.net_sent_total),
                        format_bytes(pr.net_recv_total),
                        pr.active_connections,
                        pr.exe_path,
                        pr.cmdline
                    );
                    ui.ctx().copy_text(summary);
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
                    if pr.is_hung {
                        badge_pill(ui, "NOT RESPONDING", p.red);
                    }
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
                            actions.style_changed = true;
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
                        kv(
                            ui,
                            p,
                            "Threads / Handles",
                            &format!(
                                "{} / {}",
                                if pr.thread_count > 0 {
                                    pr.thread_count.to_string()
                                } else {
                                    "—".into()
                                },
                                if pr.handle_count > 0 {
                                    pr.handle_count.to_string()
                                } else {
                                    "—".into()
                                }
                            ),
                        );
                        kv(ui, p, "Uptime", &format_uptime(pr.run_time_secs));
                        ui.label(egui::RichText::new("Parent PID").size(10.5).color(p.text_muted));
                        if let Some(ppid) = pr.parent_pid {
                            if let Some(parent) = snap.processes.iter().find(|x| x.pid == ppid) {
                                if ui
                                    .link(
                                        egui::RichText::new(format!("{} ({ppid}) →", parent.name))
                                            .font(mono(10.0)),
                                    )
                                    .on_hover_text("Jump to parent process")
                                    .clicked()
                                {
                                    state.selected = Some(parent.identity);
                                    state.confirm_kill_pid = None;
                                    state.confirm_tree_pid = None;
                                }
                            } else {
                                ui.label(
                                    egui::RichText::new(format!("{ppid} (exited)"))
                                        .font(mono(10.0))
                                        .color(p.text_dim),
                                );
                            }
                        } else {
                            ui.label(egui::RichText::new("—").font(mono(10.5)).color(p.text_dim));
                        }
                        ui.end_row();
                    });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .small_button("Connections >")
                        .on_hover_text("Filter Connections view by this PID")
                        .clicked()
                    {
                        actions.goto_connections_filter = Some(pr.pid.to_string());
                    }
                    if ui
                        .small_button("Traffic Graph >")
                        .on_hover_text("Filter Traffic Graph by this application")
                        .clicked()
                    {
                        actions.goto_graph_filter = Some(pr.name.clone());
                    }
                    if let Some(svc) = snap.services.iter().find(|s| s.pid == Some(pr.pid)) {
                        if ui
                            .small_button(format!("Service: {} >", svc.name))
                            .on_hover_text("Open owning service in Services view")
                            .clicked()
                        {
                            actions.goto_service_filter = Some(svc.name.clone());
                        }
                    }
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
                            .on_hover_text("Terminate process and all child processes")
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
                        .small_button("Affinity / SMT...")
                        .on_hover_text("Select CPU cores, disable SMT/HT (physical cores only), or save an auto-apply rule")
                        .clicked()
                    {
                        open_affinity_modal(pr.pid, &pr.name, snap, state);
                    }
                    if snap.cpu_topology.has_smt_in_group0() {
                        let smt_lbl = snap.cpu_topology.smt_label();
                        let is_already_no_smt = cur_aff.is_some_and(|(pm, sm)| {
                            let phys = snap.cpu_topology.physical_primary_mask() & sm;
                            phys != 0 && (pm & sm) == phys
                        });
                        if ui
                            .small_button(if is_already_no_smt {
                                format!("Enable {smt_lbl}")
                            } else {
                                format!("No {smt_lbl}")
                            })
                            .on_hover_text(if is_already_no_smt {
                                format!("Restore all logical cores including {smt_lbl} siblings")
                            } else {
                                format!("Restrict process to real physical cores only (disable {smt_lbl})")
                            })
                            .clicked()
                        {
                            let sm = cur_aff
                                .map(|(_, s)| s)
                                .unwrap_or_else(|| snap.cpu_topology.all_logical_mask());
                            let target = if is_already_no_smt {
                                sm
                            } else {
                                snap.cpu_topology.physical_primary_mask() & sm
                            };
                            if target != 0 {
                                hub.send(HubCommand::ProcessSetAffinity {
                                    pid: pr.pid,
                                    mask: target,
                                });
                                state.cached_affinity = Some((pr.pid, Some((target, sm))));
                            }
                        }
                    }
                    #[cfg(windows)]
                    if !pr.is_self {
                        if ui
                            .small_button("EcoQoS On")
                            .on_hover_text("Enable Windows Efficiency Mode (EcoQoS + Idle priority)")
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
                            .on_hover_text("Disable Efficiency Mode (normal QoS)")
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

                if cur_aff.is_some() || saved_aff_rule.is_some() {
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("Cores:").size(10.0).color(p.text_dim));
                        if let Some((pm, sm)) = cur_aff {
                            let desc = snap.cpu_topology.describe_affinity_mask(pm, sm);
                            let col = if (pm & sm) == sm { p.text_dim } else { p.cyan };
                            badge_pill(ui, &desc, col);
                        }
                        if let Some(rule) = saved_aff_rule {
                            badge_pill(
                                ui,
                                &format!("AUTO: {}", rule.preset.short_label(&snap.cpu_topology)),
                                p.accent,
                            );
                            if ui
                                .small_button("×")
                                .on_hover_text("Remove saved auto-apply affinity rule")
                                .clicked()
                            {
                                hub.send(HubCommand::DeleteAffinityRule {
                                    process_name: pr.name.clone(),
                                });
                            }
                        }
                    });
                }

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
                                                actions.open_rule = Some(OpenRuleRequest {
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
}

fn export_processes_csv(procs: &[&RichProcess]) -> std::io::Result<String> {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(format!(
        "rustytrace_processes_{}.csv",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    let mut out = String::from(
        "pid,parent_pid,name,user,status,is_hung,cpu_pct,memory_bytes,virtual_bytes,threads,handles,disk_read_bps,disk_write_bps,net_tx_bps,net_rx_bps,active_conns,uptime_secs,exe_path\n",
    );
    let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    for pr in procs {
        out.push_str(&format!(
            "{},{},{},{},{},{},{:.2},{},{},{},{},{:.0},{:.0},{:.0},{:.0},{},{},{}\n",
            pr.pid,
            pr.parent_pid.map(|v| v.to_string()).unwrap_or_default(),
            esc(&pr.name),
            esc(&pr.user),
            esc(&pr.status),
            pr.is_hung,
            pr.cpu_pct,
            pr.memory_bytes,
            pr.virtual_memory_bytes,
            pr.thread_count,
            pr.handle_count,
            pr.disk_read_bps,
            pr.disk_write_bps,
            pr.net_tx_bps,
            pr.net_rx_bps,
            pr.active_connections,
            pr.run_time_secs,
            esc(&pr.exe_path),
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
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
    let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut apply = false;
    let topo = &snap.cpu_topology;
    let smt_lbl = topo.smt_label();
    let sib_mask = topo.smt_sibling_mask();
    let has_smt = (sib_mask & modal.sys_mask) != 0;
    let groups = topo.physical_core_groups();
    let total_logical = modal.sys_mask.count_ones().max(1);
    let max_cores = snap.hardware.cpu_logical_cores.clamp(1, 64);

    egui::Window::new(format!("CPU Affinity — {} (PID {})", modal.name, modal.pid))
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .min_width(430.0)
        .max_width(640.0)
        .show(ctx, |ui| {
            // Hardware topology header
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format_cpu_hint(topo))
                        .font(mono(10.0))
                        .color(p.text_muted),
                );
                if snap.hardware.cpu_logical_cores > 64 {
                    badge_pill(ui, "GROUP 0 (0-63)", p.amber);
                }
            });
            ui.add_space(6.0);

            // Quick presets bar
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("All Cores").clicked() {
                    modal.mask = modal.sys_mask;
                    modal.disable_smt = false;
                }
                let phys_btn = ui.add_enabled(
                    has_smt,
                    egui::Button::new(
                        egui::RichText::new(format!("Physical Only (No {smt_lbl})")).size(11.0),
                    )
                    .small(),
                );
                if phys_btn
                    .on_hover_text(format!(
                        "Select only the primary hardware thread of every real physical core (disables {smt_lbl} sibling threads)"
                    ))
                    .on_disabled_hover_text(format!(
                        "All {} core(s) on this CPU are already real physical cores (no {smt_lbl} threads active)",
                        topo.physical_cores
                    ))
                    .clicked()
                {
                    let m = topo.physical_primary_mask() & modal.sys_mask;
                    if m != 0 {
                        modal.mask = m;
                        modal.disable_smt = true;
                    }
                }
                if topo.is_hybrid && topo.p_cores > 0 && topo.e_cores > 0 {
                    if ui
                        .small_button("P-Cores Only")
                        .on_hover_text("Select all Performance core threads")
                        .clicked()
                    {
                        let m = topo.p_core_all_mask() & modal.sys_mask;
                        if m != 0 {
                            modal.mask = m;
                            modal.disable_smt = has_smt && (m & sib_mask) == 0;
                        }
                    }
                    let p_phys = topo.p_core_physical_mask() & modal.sys_mask;
                    let p_all = topo.p_core_all_mask() & modal.sys_mask;
                    if has_smt
                        && p_phys != 0
                        && p_phys != p_all
                        && ui
                            .small_button(format!("P-Cores (No {smt_lbl})"))
                            .on_hover_text(format!(
                                "Select primary physical threads on Performance cores only (no {smt_lbl})"
                            ))
                            .clicked()
                    {
                        modal.mask = p_phys;
                        modal.disable_smt = true;
                    }
                    if ui
                        .small_button("E-Cores Only")
                        .on_hover_text("Select all Efficiency cores")
                        .clicked()
                    {
                        let m = topo.e_core_mask() & modal.sys_mask;
                        if m != 0 {
                            modal.mask = m;
                            modal.disable_smt = false;
                        }
                    }
                }
                if groups.len() >= 4 {
                    let half = groups.len() / 2;
                    if ui
                        .small_button("First Half")
                        .on_hover_text("Select the first half of physical cores (useful for CCD/NUMA isolation)")
                        .clicked()
                    {
                        let mut m = 0u64;
                        for (_, _, ids) in groups.iter().take(half) {
                            for (pos, &id) in ids.iter().enumerate() {
                                if !modal.disable_smt || pos == 0 {
                                    m |= 1u64 << id;
                                }
                            }
                        }
                        if (m & modal.sys_mask) != 0 {
                            modal.mask = m & modal.sys_mask;
                        }
                    }
                    if ui
                        .small_button("Second Half")
                        .on_hover_text("Select the second half of physical cores")
                        .clicked()
                    {
                        let mut m = 0u64;
                        for (_, _, ids) in groups.iter().skip(half) {
                            for (pos, &id) in ids.iter().enumerate() {
                                if !modal.disable_smt || pos == 0 {
                                    m |= 1u64 << id;
                                }
                            }
                        }
                        if (m & modal.sys_mask) != 0 {
                            modal.mask = m & modal.sys_mask;
                        }
                    }
                }
            });

            ui.add_space(4.0);
            // SMT / HT physical-cores-only switch
            ui.horizontal_wrapped(|ui| {
                let cb_resp = ui.add_enabled(
                    has_smt,
                    egui::Checkbox::new(
                        &mut modal.disable_smt,
                        format!("Disable {smt_lbl} — real physical cores only"),
                    ),
                );
                if cb_resp.changed() && modal.disable_smt {
                    modal.mask = topo.strip_smt_siblings(modal.mask, modal.sys_mask);
                }
                if !has_smt {
                    ui.label(
                        egui::RichText::new(format!(
                            "(no {smt_lbl} siblings — all {} cores are physical)",
                            topo.physical_cores
                        ))
                        .size(10.0)
                        .color(p.text_dim),
                    );
                } else {
                    ui.label(
                        egui::RichText::new(format!("(locks secondary {smt_lbl} sibling threads)"))
                            .size(10.0)
                            .color(p.text_dim),
                    );
                }
            });

            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt("proc_affinity_scroll")
                .max_height(310.0)
                .show(ui, |ui| {
                    if topo.is_hybrid && topo.p_cores > 0 && topo.e_cores > 0 {
                        let p_groups: Vec<_> = groups
                            .iter()
                            .filter(|(k, _, _)| *k == CoreKind::Performance)
                            .collect();
                        let e_groups: Vec<_> = groups
                            .iter()
                            .filter(|(k, _, _)| *k == CoreKind::Efficiency)
                            .collect();
                        ui.label(
                            egui::RichText::new(format!(
                                "PERFORMANCE CORES ({}P / {}T)",
                                topo.p_cores, topo.p_threads
                            ))
                            .font(mono(9.5))
                            .strong()
                            .color(p.p_core),
                        );
                        ui.add_space(2.0);
                        draw_affinity_core_groups(
                            ui,
                            p,
                            "aff_grid_p",
                            &p_groups,
                            smt_lbl,
                            &mut modal,
                        );
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "EFFICIENCY CORES ({}E / {}T)",
                                topo.e_cores, topo.e_threads
                            ))
                            .font(mono(9.5))
                            .strong()
                            .color(p.e_core),
                        );
                        ui.add_space(2.0);
                        draw_affinity_core_groups(
                            ui,
                            p,
                            "aff_grid_e",
                            &e_groups,
                            smt_lbl,
                            &mut modal,
                        );
                    } else {
                        let refs: Vec<_> = groups.iter().collect();
                        let section = if has_smt {
                            format!(
                                "PHYSICAL CORES ({}C / {}T · {} PAIRED)",
                                topo.physical_cores, max_cores, smt_lbl
                            )
                        } else {
                            format!("PHYSICAL CORES ({}C / {}T)", topo.physical_cores, max_cores)
                        };
                        ui.label(
                            egui::RichText::new(section)
                                .font(mono(9.5))
                                .strong()
                                .color(p.text_muted),
                        );
                        ui.add_space(2.0);
                        draw_affinity_core_groups(ui, p, "aff_grid_all", &refs, smt_lbl, &mut modal);
                    }
                });

            ui.add_space(8.0);
            ui.separator();

            // Persistence option
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut modal.remember_rule,
                    format!("Remember & auto-apply for \"{}\"", modal.name),
                )
                .on_hover_text(
                    "Saves this core/SMT setting to affinity_rules.json and automatically applies it whenever this process starts",
                );
                if modal.had_saved_rule && !modal.remember_rule {
                    badge_pill(ui, "WILL REMOVE RULE", p.amber);
                }
            });

            ui.add_space(4.0);
            let sel_logical = (modal.mask & modal.sys_mask).count_ones();
            let sel_phys = topo.count_selected_physical_cores(modal.mask & modal.sys_mask);
            let summary = topo.describe_affinity_mask(modal.mask, modal.sys_mask);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "{summary}  ·  {sel_phys}/{} physical  ·  Mask: 0x{:X}",
                        groups.len(),
                        modal.mask
                    ))
                    .font(mono(9.5))
                    .color(p.text_dim),
                );
            });
            if sel_logical == 0 {
                ui.label(
                    egui::RichText::new("Select at least one CPU core before applying.")
                        .size(10.0)
                        .color(p.red),
                );
            } else if modal.remember_rule && sel_logical == total_logical {
                ui.label(
                    egui::RichText::new("All cores selected — applying clears any restricted auto-apply rule.")
                        .size(9.5)
                        .color(p.text_dim),
                );
            }

            ui.add_space(6.0);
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
        state.cached_affinity = Some((modal.pid, Some((modal.mask, modal.sys_mask))));
        if modal.remember_rule {
            let preset = AffinityPreset::from_mask(modal.mask, modal.sys_mask, topo);
            hub.send(HubCommand::SaveAffinityRule {
                display_name: modal.name.clone(),
                preset,
            });
        } else if modal.had_saved_rule {
            hub.send(HubCommand::DeleteAffinityRule {
                process_name: modal.name.clone(),
            });
        }
    } else if keep_open && !cancel {
        state.affinity_modal = Some(modal);
    }
}

fn draw_affinity_core_groups(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    id_salt: &str,
    groups: &[&(CoreKind, usize, Vec<usize>)],
    smt_lbl: &str,
    modal: &mut AffinityModal,
) {
    let any_paired = groups.iter().any(|(_, _, ids)| ids.len() >= 2);
    let cols = if any_paired {
        if groups.len() <= 4 {
            2
        } else {
            4
        }
    } else if groups.len() <= 8 {
        4
    } else {
        6
    };

    egui::Grid::new(id_salt)
        .num_columns(cols)
        .spacing(if any_paired { [6.0, 5.0] } else { [8.0, 4.0] })
        .show(ui, |ui| {
            for (idx, group) in groups.iter().enumerate() {
                let (kind, ord, ref ids) = **group;
                let kind_col = match kind {
                    CoreKind::Performance => p.p_core,
                    CoreKind::Efficiency => p.e_core,
                    CoreKind::Standard => p.text,
                };
                if ids.len() >= 2 {
                    egui::Frame::none()
                        .fill(p.card_alt)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .rounding(4.0)
                        .inner_margin(egui::Margin::symmetric(6.0, 3.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                for (t_pos, &cpu_id) in ids.iter().enumerate() {
                                    let bit = 1u64 << cpu_id;
                                    let is_sib = t_pos > 0;
                                    let allowed =
                                        (modal.sys_mask & bit) != 0 && !(is_sib && modal.disable_smt);
                                    let mut checked = (modal.mask & bit) != 0;
                                    let text = if is_sib {
                                        format!("CPU{cpu_id} {smt_lbl}")
                                    } else {
                                        format!("{}{ord} ({cpu_id})", kind.short_label())
                                    };
                                    let col = if !allowed {
                                        p.text_dim
                                    } else if is_sib {
                                        p.text_muted
                                    } else {
                                        kind_col
                                    };
                                    let lbl = egui::RichText::new(text).font(mono(9.5)).color(col);
                                    let resp = ui.add_enabled(
                                        allowed,
                                        egui::Checkbox::new(&mut checked, lbl),
                                    );
                                    if resp.changed() {
                                        if checked {
                                            modal.mask |= bit;
                                            if is_sib {
                                                modal.disable_smt = false;
                                            }
                                        } else {
                                            modal.mask &= !bit;
                                        }
                                    }
                                }
                            });
                        });
                } else if let Some(&cpu_id) = ids.first() {
                    let bit = 1u64 << cpu_id;
                    let allowed = (modal.sys_mask & bit) != 0;
                    let mut checked = (modal.mask & bit) != 0;
                    let col = if !allowed { p.text_muted } else { kind_col };
                    let lbl = egui::RichText::new(format!("{}{cpu_id}", kind.short_label()))
                        .font(mono(10.0))
                        .color(col);
                    if ui
                        .add_enabled(allowed, egui::Checkbox::new(&mut checked, lbl))
                        .changed()
                    {
                        if checked {
                            modal.mask |= bit;
                        } else {
                            modal.mask &= !bit;
                        }
                    }
                }
                if (idx + 1) % cols == 0 {
                    ui.end_row();
                }
            }
        });
}
