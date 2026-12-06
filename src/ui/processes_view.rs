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
            confirm_kill_pid: None,
            confirm_tree_pid: None,
            affinity_modal: None,
            status_msg: None,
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
        ui.horizontal_wrapped(|ui| {
            let sr = ui.add(
                egui::TextEdit::singleline(&mut state.search)
                    .hint_text("Search name, PID, path, user, cmdline...")
                    .desired_width(240.0),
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
                badge_pill(
                    ui,
                    &format!(
                        "Self: {:.1}% CPU · {}",
                        snap.self_usage.cpu_pct,
                        format_bytes(snap.self_usage.memory_bytes)
                    ),
                    p.cyan,
                );
                let hung_cnt = snap.processes.iter().filter(|pr| pr.is_hung).count();
                if hung_cnt > 0 {
                    badge_pill(ui, &format!("{hung_cnt} hung"), p.red);
                }
                ui.label(
                    egui::RichText::new(format!("{} processes", snap.processes.len()))
                        .font(mono(10.5))
                        .color(p.text_muted),
                );
            });
        });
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
                                if ui.button("CPU Affinity...").clicked() {
                                    let (pm, sm) = crate::platform::get_process_affinity(pr.pid)
                                        .unwrap_or_else(|| {
                                            let n = snap.hardware.cpu_logical_cores.min(64);
                                            let all = if n >= 64 {
                                                u64::MAX
                                            } else {
                                                (1u64 << n) - 1
                                            };
                                            (all, all)
                                        });
                                    state.affinity_modal = Some(AffinityModal {
                                        pid: pr.pid,
                                        name: pr.name.clone(),
                                        mask: pm,
                                        sys_mask: sm,
                                    });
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
                        .small_button("Affinity...")
                        .on_hover_text("Set CPU core affinity")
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
