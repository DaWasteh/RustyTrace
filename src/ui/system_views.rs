//! System management and hardware views:
//! - App History (cumulative per-app CPU/RAM/Disk/Network/IPs)
//! - Services (Windows SCM / Linux systemd / macOS launchctl)
//! - Startup Apps (Registry Run + StartupApproved / XDG autostart / LaunchAgents)
//! - Storage & SMART + Async Directory Treemap Analyzer
//! - Users & Installed Applications
//! - Hardware Info & Integrated Benchmarks
use crate::platform::ServiceAction;
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::ui::charts::{
    badge_pill, draw_disk_treemap, format_bytes, format_cpu_time, format_time_hms, format_uptime,
    section_heading, segmented_bar,
};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use eframe::egui::{self, Stroke, Vec2};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HistorySortCol {
    App,
    #[default]
    CpuTime,
    PeakRam,
    NetSent,
    NetRecv,
    Conns,
    UniqueIps,
    DiskRead,
    DiskWrite,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SvcSortCol {
    #[default]
    DisplayName,
    Name,
    Status,
    Pid,
    Startup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsSortCol {
    #[default]
    Name,
    Version,
    Publisher,
    Size,
    Installed,
}

pub struct SystemViewsState {
    pub history_search: String,
    pub focus_history_search: bool,
    pub history_sort: HistorySortCol,
    pub history_asc: bool,
    pub svc_search: String,
    pub focus_svc_search: bool,
    pub svc_running_only: bool,
    pub svc_sort: SvcSortCol,
    pub svc_asc: bool,
    pub startup_search: String,
    pub focus_startup_search: bool,
    pub apps_tab_users: bool,
    pub apps_search: String,
    pub focus_apps_search: bool,
    pub apps_sort: AppsSortCol,
    pub apps_asc: bool,
    pub scan_path: String,
    pub bench_dir: String,
    pub status_msg: Option<(bool, String)>,
    svc_requested: bool,
    startup_requested: bool,
    apps_requested: bool,
    smart_requested: bool,
}

impl Default for SystemViewsState {
    fn default() -> Self {
        let default_scan = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .display()
            .to_string();
        let default_bench = std::env::temp_dir().display().to_string();
        Self {
            history_search: String::new(),
            focus_history_search: false,
            history_sort: HistorySortCol::CpuTime,
            history_asc: false,
            svc_search: String::new(),
            focus_svc_search: false,
            svc_running_only: false,
            svc_sort: SvcSortCol::DisplayName,
            svc_asc: true,
            startup_search: String::new(),
            focus_startup_search: false,
            apps_tab_users: false,
            apps_search: String::new(),
            focus_apps_search: false,
            apps_sort: AppsSortCol::Name,
            apps_asc: true,
            scan_path: default_scan,
            bench_dir: default_bench,
            status_msg: None,
            svc_requested: false,
            startup_requested: false,
            apps_requested: false,
            smart_requested: false,
        }
    }
}

// ── 1. App History ──────────────────────────────────────────────────────────

pub fn render_app_history(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) {
    let mut do_export = false;
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            section_heading(
                ui,
                p,
                "Application Usage History",
                Some(&format!(
                    "{} app(s) tracked since {}",
                    snap.app_history.len(),
                    format_time_hms(snap.app_history_since_ms)
                )),
            );
            let sr = ui.add(
                egui::TextEdit::singleline(&mut state.history_search)
                    .hint_text("Filter app...")
                    .desired_width(210.0),
            );
            if state.focus_history_search {
                sr.request_focus();
                state.focus_history_search = false;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Reset History").clicked() {
                    hub.send(HubCommand::ResetAppHistory);
                }
                if ui.button("Export CSV").clicked() {
                    do_export = true;
                }
            });
        });
        draw_status_banner(ui, p, state);
    });

    ui.add_space(6.0);
    let q = state.history_search.trim().to_lowercase();
    let mut rows: Vec<_> = snap
        .app_history
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.display_name.to_lowercase().contains(&q)
                || e.exe_path.to_lowercase().contains(&q)
        })
        .collect();
    rows.sort_by(|a, b| {
        let ord = match state.history_sort {
            HistorySortCol::App => a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()),
            HistorySortCol::CpuTime => a
                .cpu_seconds
                .partial_cmp(&b.cpu_seconds)
                .unwrap_or(std::cmp::Ordering::Equal),
            HistorySortCol::PeakRam => a.peak_memory_bytes.cmp(&b.peak_memory_bytes),
            HistorySortCol::NetSent => a.net_sent_bytes.cmp(&b.net_sent_bytes),
            HistorySortCol::NetRecv => a.net_recv_bytes.cmp(&b.net_recv_bytes),
            HistorySortCol::Conns => a.connections_seen.cmp(&b.connections_seen),
            HistorySortCol::UniqueIps => a.remote_ips.len().cmp(&b.remote_ips.len()),
            HistorySortCol::DiskRead => a.disk_read_bytes.cmp(&b.disk_read_bytes),
            HistorySortCol::DiskWrite => a.disk_write_bytes.cmp(&b.disk_write_bytes),
            HistorySortCol::Active => a
                .active_seconds
                .partial_cmp(&b.active_seconds)
                .unwrap_or(std::cmp::Ordering::Equal),
        };
        if state.history_asc { ord } else { ord.reverse() }
    });
    if do_export {
        state.status_msg = match export_app_history_csv(&rows) {
            Ok(path) => Some((true, format!("Exported {} app(s) to {path}", rows.len()))),
            Err(e) => Some((false, format!("Export failed: {e}"))),
        };
    }

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::Frame::none()
                .fill(p.header_bg)
                .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::App, "Application", 180.0, true);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::CpuTime, "CPU Time", 86.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::PeakRam, "Peak RAM", 84.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::NetSent, "Net Sent", 82.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::NetRecv, "Net Recv", 82.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::Conns, "Conns", 62.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::UniqueIps, "IPs", 52.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::DiskRead, "Disk Read", 82.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::DiskWrite, "Disk Write", 82.0, false);
                        sort_btn(ui, p, &mut state.history_sort, &mut state.history_asc, HistorySortCol::Active, "Active", 72.0, false);
                    });
                });

            egui::ScrollArea::both()
                .max_height(ui.available_height().max(220.0))
                .show_rows(ui, 24.0, rows.len(), |ui, range| {
                    for i in range {
                        let e = rows[i];
                        egui::Frame::none()
                            .fill(p.row_bg(false, false, i % 2 == 1))
                            .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add_sized(
                                        [180.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&e.display_name).size(11.5),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&e.exe_path);
                                    mono_cell(ui, &format_cpu_time(e.cpu_seconds), 86.0, p.accent);
                                    mono_cell(ui, &format_bytes(e.peak_memory_bytes), 84.0, p.purple);
                                    mono_cell(ui, &format_bytes(e.net_sent_bytes), 82.0, p.cyan);
                                    mono_cell(ui, &format_bytes(e.net_recv_bytes), 82.0, p.green);
                                    mono_cell(
                                        ui,
                                        &e.connections_seen.to_string(),
                                        62.0,
                                        if e.connections_seen == 0 { p.text_dim } else { p.accent },
                                    );
                                    mono_cell(
                                        ui,
                                        &e.remote_ips.len().to_string(),
                                        52.0,
                                        if e.remote_ips.is_empty() { p.text_dim } else { p.text },
                                    );
                                    mono_cell(ui, &format_bytes(e.disk_read_bytes), 82.0, p.text_muted);
                                    mono_cell(ui, &format_bytes(e.disk_write_bytes), 82.0, p.text_muted);
                                    mono_cell(
                                        ui,
                                        &format_uptime(e.active_seconds as u64),
                                        72.0,
                                        p.text_dim,
                                    );
                                });
                            });
                    }
                });
        });
}

// ── 2. Services ─────────────────────────────────────────────────────────────

pub fn render_services(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) -> Option<u32> {
    if !snap.services_loaded && !state.svc_requested {
        state.svc_requested = true;
        hub.send(HubCommand::RefreshServices);
    }

    let mut goto_pid: Option<u32> = None;
    let mut do_export = false;
    let running_count = snap.services.iter().filter(|s| s.running).count();
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            section_heading(
                ui,
                p,
                "System Services",
                Some(&format!(
                    "{running_count} running / {} total",
                    snap.services.len()
                )),
            );
            let sr = ui.add(
                egui::TextEdit::singleline(&mut state.svc_search)
                    .hint_text("Search service name...")
                    .desired_width(220.0),
            );
            if state.focus_svc_search {
                sr.request_focus();
                state.focus_svc_search = false;
            }
            ui.checkbox(&mut state.svc_running_only, "Running only");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    hub.send(HubCommand::RefreshServices);
                }
                if ui.button("Export CSV").clicked() {
                    do_export = true;
                }
                if !snap.elevated {
                    badge_pill(ui, "Admin needed to Start/Stop", p.amber);
                }
            });
        });
        draw_status_banner(ui, p, state);
    });

    ui.add_space(6.0);
    let q = state.svc_search.trim().to_lowercase();
    let mut rows: Vec<_> = snap
        .services
        .iter()
        .filter(|s| {
            (!state.svc_running_only || s.running)
                && (q.is_empty()
                    || s.name.to_lowercase().contains(&q)
                    || s.display_name.to_lowercase().contains(&q)
                    || s.description.to_lowercase().contains(&q)
                    || s.pid.map(|v| v.to_string().contains(&q)).unwrap_or(false))
        })
        .collect();
    rows.sort_by(|a, b| {
        let ord = match state.svc_sort {
            SvcSortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            SvcSortCol::DisplayName => a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()),
            SvcSortCol::Status => a.running.cmp(&b.running).then_with(|| a.status.cmp(&b.status)),
            SvcSortCol::Pid => a.pid.unwrap_or(0).cmp(&b.pid.unwrap_or(0)),
            SvcSortCol::Startup => a.startup_type.to_lowercase().cmp(&b.startup_type.to_lowercase()),
        };
        if state.svc_asc { ord } else { ord.reverse() }
    });
    if do_export {
        state.status_msg = match export_services_csv(&rows) {
            Ok(path) => Some((true, format!("Exported {} service(s) to {path}", rows.len()))),
            Err(e) => Some((false, format!("Export failed: {e}"))),
        };
    }

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::Frame::none()
                .fill(p.header_bg)
                .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        sort_btn(ui, p, &mut state.svc_sort, &mut state.svc_asc, SvcSortCol::Name, "Service Name", 175.0, true);
                        sort_btn(ui, p, &mut state.svc_sort, &mut state.svc_asc, SvcSortCol::DisplayName, "Display Name", 240.0, true);
                        sort_btn(ui, p, &mut state.svc_sort, &mut state.svc_asc, SvcSortCol::Status, "Status", 95.0, false);
                        sort_btn(ui, p, &mut state.svc_sort, &mut state.svc_asc, SvcSortCol::Pid, "PID", 58.0, true);
                        sort_btn(ui, p, &mut state.svc_sort, &mut state.svc_asc, SvcSortCol::Startup, "Startup", 105.0, true);
                        hdr(ui, p, "Controls", 150.0);
                    });
                });

            egui::ScrollArea::both()
                .max_height(ui.available_height().max(220.0))
                .show_rows(ui, 25.0, rows.len(), |ui, range| {
                    for i in range {
                        let s = rows[i];
                        let row_resp = egui::Frame::none()
                            .fill(p.row_bg(false, false, i % 2 == 1))
                            .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    mono_cell(ui, &s.name, 175.0, p.text);
                                    let dresp = ui.add_sized(
                                        [240.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&s.display_name)
                                                .size(11.0)
                                                .color(p.text_muted),
                                        )
                                        .truncate(),
                                    );
                                    if !s.description.is_empty() {
                                        dresp.on_hover_text(&s.description);
                                    }
                                    ui.add_sized(
                                        [95.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&s.status)
                                                .font(mono(10.0))
                                                .color(if s.running { p.green } else { p.text_dim }),
                                        )
                                        .truncate(),
                                    );
                                    if let Some(pid) = s.pid.filter(|&v| v > 0) {
                                        let presp = ui
                                            .add_sized(
                                                [58.0, 19.0],
                                                egui::Label::new(
                                                    egui::RichText::new(pid.to_string())
                                                        .font(mono(10.0))
                                                        .color(p.accent),
                                                )
                                                .sense(egui::Sense::click()),
                                            )
                                            .on_hover_text("Click to jump to process");
                                        if presp.clicked() {
                                            goto_pid = Some(pid);
                                        }
                                    } else {
                                        mono_cell(ui, "—", 58.0, p.text_dim);
                                    }
                                    mono_cell(ui, &s.startup_type, 105.0, p.text_dim);

                                    if s.running {
                                        if ui
                                            .add_enabled(snap.elevated, egui::Button::new("Stop").small())
                                            .clicked()
                                        {
                                            hub.send(HubCommand::ControlService {
                                                name: s.name.clone(),
                                                action: ServiceAction::Stop,
                                            });
                                        }
                                        if ui
                                            .add_enabled(
                                                snap.elevated,
                                                egui::Button::new("Restart").small(),
                                            )
                                            .clicked()
                                        {
                                            hub.send(HubCommand::ControlService {
                                                name: s.name.clone(),
                                                action: ServiceAction::Restart,
                                            });
                                        }
                                    } else if ui
                                        .add_enabled(snap.elevated, egui::Button::new("Start").small())
                                        .clicked()
                                    {
                                        hub.send(HubCommand::ControlService {
                                            name: s.name.clone(),
                                            action: ServiceAction::Start,
                                        });
                                    }
                                });
                            })
                            .response;
                        row_resp.interact(egui::Sense::click()).context_menu(|ui| {
                            ui.label(egui::RichText::new(&s.name).strong().size(11.0));
                            ui.separator();
                            if s.running {
                                if ui
                                    .add_enabled(snap.elevated, egui::Button::new("Stop Service"))
                                    .clicked()
                                {
                                    hub.send(HubCommand::ControlService {
                                        name: s.name.clone(),
                                        action: ServiceAction::Stop,
                                    });
                                    ui.close_menu();
                                }
                                if ui
                                    .add_enabled(snap.elevated, egui::Button::new("Restart Service"))
                                    .clicked()
                                {
                                    hub.send(HubCommand::ControlService {
                                        name: s.name.clone(),
                                        action: ServiceAction::Restart,
                                    });
                                    ui.close_menu();
                                }
                            } else if ui
                                .add_enabled(snap.elevated, egui::Button::new("Start Service"))
                                .clicked()
                            {
                                hub.send(HubCommand::ControlService {
                                    name: s.name.clone(),
                                    action: ServiceAction::Start,
                                });
                                ui.close_menu();
                            }
                            if let Some(pid) = s.pid.filter(|&v| v > 0) {
                                if ui.button(format!("Go to Process (PID {pid}) >")).clicked() {
                                    goto_pid = Some(pid);
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            if ui.button("Copy Service Name").clicked() {
                                ui.ctx().copy_text(s.name.clone());
                                ui.close_menu();
                            }
                            if ui.button("Copy Display Name").clicked() {
                                ui.ctx().copy_text(s.display_name.clone());
                                ui.close_menu();
                            }
                        });
                    }
                });
        });
    goto_pid
}

// ── 3. Startup Apps ─────────────────────────────────────────────────────────

pub fn render_startup_apps(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) {
    if !snap.startup_loaded && !state.startup_requested {
        state.startup_requested = true;
        hub.send(HubCommand::RefreshStartup);
    }

    let mut do_export = false;
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            section_heading(
                ui,
                p,
                "Startup Applications",
                Some(&format!("{} entries", snap.startup_apps.len())),
            );
            let sr = ui.add(
                egui::TextEdit::singleline(&mut state.startup_search)
                    .hint_text("Search name or command...")
                    .desired_width(240.0),
            );
            if state.focus_startup_search {
                sr.request_focus();
                state.focus_startup_search = false;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    hub.send(HubCommand::RefreshStartup);
                }
                if ui.button("Export CSV").clicked() {
                    do_export = true;
                }
            });
        });
        draw_status_banner(ui, p, state);
    });

    ui.add_space(6.0);
    let q = state.startup_search.trim().to_lowercase();
    let rows: Vec<_> = snap
        .startup_apps
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.name.to_lowercase().contains(&q)
                || e.command.to_lowercase().contains(&q)
                || e.scope.to_lowercase().contains(&q)
        })
        .collect();
    if do_export {
        state.status_msg = match export_startup_csv(&rows) {
            Ok(path) => Some((true, format!("Exported {} startup item(s) to {path}", rows.len()))),
            Err(e) => Some((false, format!("Export failed: {e}"))),
        };
    }

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(ui.available_height().max(220.0))
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.add_space(20.0);
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                egui::RichText::new("No startup items found.")
                                    .color(p.text_muted),
                            );
                        });
                        return;
                    }
                    for (i, e) in rows.iter().enumerate() {
                        egui::Frame::none()
                            .fill(p.row_bg(false, false, i % 2 == 1))
                            .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    badge_pill(
                                        ui,
                                        if e.enabled { "ENABLED" } else { "DISABLED" },
                                        if e.enabled { p.green } else { p.text_dim },
                                    );
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new(&e.name)
                                                .strong()
                                                .size(12.0)
                                                .color(if e.enabled { p.text } else { p.text_muted }),
                                        );
                                        ui.label(
                                            egui::RichText::new(&e.command)
                                                .font(mono(9.5))
                                                .color(p.text_dim),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if e.can_toggle {
                                                let lbl = if e.enabled { "Disable" } else { "Enable" };
                                                if ui.small_button(lbl).clicked() {
                                                    hub.send(HubCommand::ToggleStartup {
                                                        entry: (*e).clone(),
                                                        enable: !e.enabled,
                                                    });
                                                }
                                            }
                                            badge_pill(ui, &e.scope, p.accent);
                                        },
                                    );
                                });
                            });
                    }
                });
        });
}

// ── 4. Storage, SMART & Interactive Disk-Space Treemap ──────────────────────

pub fn render_storage_smart(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) {
    if snap.drive_smart.is_empty() && !snap.smart_loading && !state.smart_requested {
        state.smart_requested = true;
        hub.send(HubCommand::RefreshSmart);
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        // Logical Volumes
        p.card_frame().show(ui, |ui| {
            section_heading(ui, p, "Logical Drives & Volumes", Some("click 'Scan' to inspect disk usage"));
            ui.add_space(6.0);
            for d in &snap.disks {
                let frac = if d.total_bytes > 0 {
                    d.used_bytes as f32 / d.total_bytes as f32
                } else {
                    0.0
                };
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [210.0, 20.0],
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "{} {} ({} · {})",
                                d.mount_point, d.name, d.kind, d.file_system
                            ))
                            .font(mono(10.5)),
                        )
                        .truncate(),
                    );
                    if ui.small_button("Scan").clicked() {
                        state.scan_path = d.mount_point.clone();
                        hub.disk_analyzer.start_scan(PathBuf::from(&d.mount_point));
                    }
                    segmented_bar(
                        ui,
                        p,
                        18.0,
                        frac,
                        with_alpha(if frac > 0.9 { p.red } else { p.accent }, 180),
                        &format!("{} used ({:.1}%)", format_bytes(d.used_bytes), frac * 100.0),
                        &format!(
                            "{} free / {}",
                            format_bytes(d.available_bytes),
                            format_bytes(d.total_bytes)
                        ),
                    );
                });
                ui.add_space(3.0);
            }
        });

        ui.add_space(10.0);

        // SMART / NVMe Health
        p.card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                section_heading(
                    ui,
                    p,
                    "Physical Drives & SMART Health",
                    Some(if snap.smart_loading { "querying..." } else { "hardware reliability" }),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Refresh SMART").clicked() {
                        hub.send(HubCommand::RefreshSmart);
                    }
                });
            });
            ui.add_space(6.0);
            if snap.drive_smart.is_empty() {
                ui.label(
                    egui::RichText::new(if snap.smart_loading {
                        "Querying storage reliability counters in background..."
                    } else {
                        "No physical SMART records returned (run elevated on Windows or install smartmontools on Linux)."
                    })
                    .color(p.text_muted),
                );
            } else {
                for drv in &snap.drive_smart {
                    let hcol = if drv.health_status.eq_ignore_ascii_case("Healthy") {
                        p.green
                    } else if drv.health_status.eq_ignore_ascii_case("FAILING")
                        || drv.health_status.eq_ignore_ascii_case("Unhealthy")
                    {
                        p.red
                    } else {
                        p.amber
                    };
                    egui::Frame::none()
                        .fill(p.card_alt)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .rounding(5.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge_pill(ui, &drv.health_status.to_uppercase(), hcol);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} — {}",
                                        drv.device_id, drv.model
                                    ))
                                    .strong()
                                    .size(12.0),
                                );
                                badge_pill(
                                    ui,
                                    &format!("{} · {}", drv.interface_type, drv.media_type),
                                    p.cyan,
                                );
                                badge_pill(ui, &format_bytes(drv.size_bytes), p.purple);
                                if let Some(t) = drv.temperature_c {
                                    badge_pill(
                                        ui,
                                        &format!("{t:.0} °C"),
                                        if t > 65.0 { p.red } else { p.green },
                                    );
                                }
                                if let Some(w) = drv.wear_pct {
                                    badge_pill(ui, &format!("Wear {w}%"), p.amber);
                                }
                                if let Some(h) = drv.power_on_hours {
                                    badge_pill(ui, &format!("{h} hrs"), p.text_muted);
                                }
                            });
                            ui.label(
                                egui::RichText::new(format!(
                                    "S/N: {}   ·   Read err: {}   ·   Write err: {}   ·   {}",
                                    drv.serial,
                                    drv.read_errors
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "N/A".into()),
                                    drv.write_errors
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "N/A".into()),
                                    drv.smart_note
                                ))
                                .font(mono(9.5))
                                .color(p.text_dim),
                            );
                        });
                    ui.add_space(4.0);
                }
            }
        });

        ui.add_space(10.0);

        // Interactive Disk Space Analyzer Treemap
        p.card_frame().show(ui, |ui| {
            let progress = hub.disk_analyzer.snapshot();
            section_heading(
                ui,
                p,
                "Disk Space Treemap Analyzer",
                Some("click any folder rectangle to drill down"),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.scan_path)
                        .hint_text("Directory or drive path to scan...")
                        .desired_width(360.0),
                );
                if progress.running {
                    if ui.button("Cancel").clicked() {
                        hub.disk_analyzer.cancel();
                    }
                    ui.label(
                        egui::RichText::new(format!(
                            "Scanning... {} files ({})",
                            progress.files_scanned,
                            format_bytes(progress.bytes_scanned)
                        ))
                        .font(mono(10.5))
                        .color(p.amber),
                    );
                } else if ui.button("Analyze Folder").clicked() {
                    hub.disk_analyzer.start_scan(PathBuf::from(&state.scan_path));
                }
                if let Some(parent) = PathBuf::from(&state.scan_path).parent() {
                    let parent_s = parent.display().to_string();
                    if !parent_s.is_empty() && parent_s != state.scan_path && ui.small_button("Up").clicked() {
                        state.scan_path = parent_s.clone();
                        hub.disk_analyzer.start_scan(PathBuf::from(parent_s));
                    }
                }
            });

            if let Some(ref err) = progress.error {
                ui.label(egui::RichText::new(err).color(p.red));
            }

            if let Some(ref root) = progress.result {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{}  —  {} across {} files (scanned in {} ms)",
                        root.path.display(),
                        format_bytes(root.size_bytes),
                        root.file_count,
                        progress.elapsed_ms
                    ))
                    .font(mono(10.0))
                    .color(p.text_muted),
                );
                ui.add_space(4.0);
                if let Some(sub) = draw_disk_treemap(ui, p, root, 250.0) {
                    state.scan_path = sub.display().to_string();
                    hub.disk_analyzer.start_scan(sub);
                }
            }
        });
    });
}

// ── 5. Users & Installed Apps ───────────────────────────────────────────────

pub fn render_users_and_apps(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) {
    if !snap.installed_loaded && !state.apps_tab_users && !state.apps_requested {
        state.apps_requested = true;
        hub.send(HubCommand::RefreshInstalledApps);
    }

    let mut do_export_apps = false;
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.apps_tab_users,
                false,
                format!("Installed Apps ({})", snap.installed_apps.len()),
            );
            ui.selectable_value(
                &mut state.apps_tab_users,
                true,
                format!("Active Users ({})", snap.user_sessions.len()),
            );
            ui.separator();
            if !state.apps_tab_users {
                let sr = ui.add(
                    egui::TextEdit::singleline(&mut state.apps_search)
                        .hint_text("Search application, publisher, version...")
                        .desired_width(250.0),
                );
                if state.focus_apps_search {
                    sr.request_focus();
                    state.focus_apps_search = false;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    if state.apps_tab_users {
                        hub.send(HubCommand::RefreshUsers);
                    } else {
                        hub.send(HubCommand::RefreshInstalledApps);
                    }
                }
                if !state.apps_tab_users && ui.button("Export CSV").clicked() {
                    do_export_apps = true;
                }
            });
        });
        draw_status_banner(ui, p, state);
    });

    ui.add_space(6.0);

    if state.apps_tab_users {
        p.card_frame().show(ui, |ui| {
            if snap.user_sessions.is_empty() {
                ui.label(egui::RichText::new("No active user sessions reported.").color(p.text_muted));
            } else {
                for u in &snap.user_sessions {
                    ui.horizontal(|ui| {
                        badge_pill(
                            ui,
                            &u.state.to_uppercase(),
                            if u.state == "Active" { p.green } else { p.amber },
                        );
                        ui.label(
                            egui::RichText::new(if u.domain.is_empty() {
                                u.username.clone()
                            } else {
                                format!("{}\\{}", u.domain, u.username)
                            })
                            .strong()
                            .size(12.5),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "Session #{} ({})",
                                u.session_id, u.session_name
                            ))
                            .font(mono(10.5))
                            .color(p.text_muted),
                        );
                    });
                    ui.add_space(4.0);
                }
            }
        });
    } else {
        let q = state.apps_search.trim().to_lowercase();
        let mut rows: Vec<_> = snap
            .installed_apps
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.name.to_lowercase().contains(&q)
                    || a.publisher.to_lowercase().contains(&q)
                    || a.version.to_lowercase().contains(&q)
            })
            .collect();
        rows.sort_by(|a, b| {
            let ord = match state.apps_sort {
                AppsSortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                AppsSortCol::Version => a.version.to_lowercase().cmp(&b.version.to_lowercase()),
                AppsSortCol::Publisher => a.publisher.to_lowercase().cmp(&b.publisher.to_lowercase()),
                AppsSortCol::Size => a.size_kb.unwrap_or(0).cmp(&b.size_kb.unwrap_or(0)),
                AppsSortCol::Installed => a.install_date.cmp(&b.install_date),
            };
            if state.apps_asc { ord } else { ord.reverse() }
        });
        if do_export_apps {
            state.status_msg = match export_installed_apps_csv(&rows) {
                Ok(path) => Some((true, format!("Exported {} app(s) to {path}", rows.len()))),
                Err(e) => Some((false, format!("Export failed: {e}"))),
            };
        }

        egui::Frame::none()
            .fill(p.card)
            .stroke(Stroke::new(1.0_f32, p.border))
            .rounding(6.0)
            .show(ui, |ui| {
                egui::Frame::none()
                    .fill(p.header_bg)
                    .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            sort_btn(ui, p, &mut state.apps_sort, &mut state.apps_asc, AppsSortCol::Name, "Application / Package", 300.0, true);
                            sort_btn(ui, p, &mut state.apps_sort, &mut state.apps_asc, AppsSortCol::Version, "Version", 130.0, true);
                            sort_btn(ui, p, &mut state.apps_sort, &mut state.apps_asc, AppsSortCol::Publisher, "Publisher", 220.0, true);
                            sort_btn(ui, p, &mut state.apps_sort, &mut state.apps_asc, AppsSortCol::Size, "Size", 86.0, false);
                            sort_btn(ui, p, &mut state.apps_sort, &mut state.apps_asc, AppsSortCol::Installed, "Installed", 86.0, false);
                        });
                    });
                egui::ScrollArea::both()
                    .max_height(ui.available_height().max(220.0))
                    .show_rows(ui, 23.0, rows.len(), |ui, range| {
                        for i in range {
                            let a = rows[i];
                            egui::Frame::none()
                                .fill(p.row_bg(false, false, i % 2 == 1))
                                .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [300.0, 18.0],
                                            egui::Label::new(egui::RichText::new(&a.name).size(11.0))
                                                .truncate(),
                                        )
                                        .on_hover_text(&a.install_location);
                                        mono_cell(ui, &a.version, 130.0, p.cyan);
                                        ui.add_sized(
                                            [220.0, 18.0],
                                            egui::Label::new(
                                                egui::RichText::new(&a.publisher)
                                                    .size(10.5)
                                                    .color(p.text_muted),
                                            )
                                            .truncate(),
                                        );
                                        mono_cell(
                                            ui,
                                            &a.size_kb
                                                .map(|k| format_bytes(k * 1024))
                                                .unwrap_or_else(|| "—".into()),
                                            86.0,
                                            p.text_muted,
                                        );
                                        mono_cell(ui, &a.install_date, 86.0, p.text_dim);
                                    });
                                });
                        }
                    });
            });
    }
}

// ── 6. System Info & Integrated Benchmarks ──────────────────────────────────

pub fn render_hardware_and_benchmarks(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
) {
    let hw = &snap.hardware;
    let bstate = hub.benchmarks.snapshot();

    egui::ScrollArea::vertical().show(ui, |ui| {
        p.card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                section_heading(ui, p, "System & Hardware Properties", Some(&hw.hostname));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Copy Specs")
                        .on_hover_text("Copy system & hardware summary to clipboard")
                        .clicked()
                    {
                        let gpus_txt = if snap.gpus.is_empty() {
                            "None".to_string()
                        } else {
                            snap.gpus
                                .iter()
                                .map(|g| {
                                    format!(
                                        "{} ({}, VRAM {})",
                                        g.name,
                                        g.vendor,
                                        format_bytes(g.vram_total_bytes)
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join(" | ")
                        };
                        let specs = format!(
                            "Host: {}\nOS: {} ({})\nKernel/Arch: {} · {}\nCPU: {} ({} socket, {}P/{}L, P:{} E:{})\nCaches: L1 {} · L2 {} · L3 {}\nRAM/Swap: {} / {}\nGPU(s): {}\nMotherboard: {}\nBIOS: {}\nFirewall: {}\nTelemetry: {}",
                            hw.hostname,
                            hw.os_name,
                            hw.os_version,
                            hw.kernel_version,
                            hw.architecture,
                            hw.cpu_brand,
                            hw.cpu_sockets.max(1),
                            hw.cpu_physical_cores,
                            hw.cpu_logical_cores,
                            hw.p_core_count,
                            hw.e_core_count,
                            format_bytes(hw.l1_cache_bytes),
                            format_bytes(hw.l2_cache_bytes),
                            format_bytes(hw.l3_cache_bytes),
                            format_bytes(hw.total_memory_bytes),
                            format_bytes(hw.total_swap_bytes),
                            gpus_txt,
                            hw.motherboard,
                            hw.bios,
                            hw.firewall_backend,
                            hw.network_telemetry_mode
                        );
                        ui.ctx().copy_text(specs);
                        state.status_msg = Some((true, "Copied hardware specs to clipboard.".to_string()));
                    }
                });
            });
            draw_status_banner(ui, p, state);
            ui.add_space(6.0);
            egui::Grid::new("hw_info_grid")
                .num_columns(2)
                .spacing([24.0, 5.0])
                .show(ui, |ui| {
                    kv(ui, p, "Operating System", &format!("{} ({})", hw.os_name, hw.os_version));
                    kv(ui, p, "Kernel / Arch", &format!("{} · {}", hw.kernel_version, hw.architecture));
                    kv(ui, p, "Processor", &hw.cpu_brand);
                    kv(
                        ui,
                        p,
                        "Core Topology",
                        &format!(
                            "{} socket(s) · {} physical / {} logical (P: {}, E: {})",
                            hw.cpu_sockets.max(1),
                            hw.cpu_physical_cores,
                            hw.cpu_logical_cores,
                            hw.p_core_count,
                            hw.e_core_count
                        ),
                    );
                    if hw.l1_cache_bytes + hw.l2_cache_bytes + hw.l3_cache_bytes > 0 {
                        kv(
                            ui,
                            p,
                            "CPU Cache",
                            &format!(
                                "L1 {} · L2 {} · L3 {}",
                                format_bytes(hw.l1_cache_bytes),
                                format_bytes(hw.l2_cache_bytes),
                                format_bytes(hw.l3_cache_bytes)
                            ),
                        );
                    }
                    kv(
                        ui,
                        p,
                        "Memory / Swap",
                        &format!(
                            "{} RAM · {} Swap",
                            format_bytes(hw.total_memory_bytes),
                            format_bytes(hw.total_swap_bytes)
                        ),
                    );
                    kv(ui, p, "Motherboard", &hw.motherboard);
                    kv(ui, p, "BIOS / Firmware", &hw.bios);
                    kv(ui, p, "System Uptime", &format_uptime(snap.uptime_secs));
                    kv(ui, p, "Firewall Engine", &hw.firewall_backend);
                    kv(ui, p, "Network Telemetry", &hw.network_telemetry_mode);
                    kv(
                        ui,
                        p,
                        "Privilege Level",
                        if snap.elevated {
                            "Elevated (Administrator / root)"
                        } else {
                            "Standard User (non-elevated)"
                        },
                    );
                    kv(ui, p, "ETW Events Seen", &snap.etw_events.to_string());
                });
        });

        ui.add_space(10.0);

        p.card_frame().show(ui, |ui| {
            section_heading(
                ui,
                p,
                "Integrated Hardware Benchmarks",
                Some("runs in background; temp files are deleted automatically"),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let busy = bstate.running;
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new("CPU Single-Core (1T)").min_size(Vec2::new(150.0, 30.0)),
                    )
                    .clicked()
                {
                    hub.benchmarks.run_cpu_benchmark(false);
                }
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new("CPU Multi-Core (All T)").min_size(Vec2::new(155.0, 30.0)),
                    )
                    .clicked()
                {
                    hub.benchmarks.run_cpu_benchmark(true);
                }
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new("Memory Bandwidth").min_size(Vec2::new(145.0, 30.0)),
                    )
                    .clicked()
                {
                    hub.benchmarks.run_memory_benchmark();
                }
                ui.add(
                    egui::TextEdit::singleline(&mut state.bench_dir).desired_width(180.0),
                );
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new("Disk Seq R/W (64 MB)").min_size(Vec2::new(150.0, 30.0)),
                    )
                    .clicked()
                {
                    hub.benchmarks.run_disk_benchmark(PathBuf::from(&state.bench_dir));
                }
            });

            if bstate.running {
                ui.add_space(6.0);
                segmented_bar(
                    ui,
                    p,
                    18.0,
                    bstate.progress,
                    p.accent,
                    &bstate.current_label,
                    &format!("{:.0}%", bstate.progress * 100.0),
                );
            }
            if let Some(ref err) = bstate.last_error {
                ui.label(egui::RichText::new(err).color(p.red));
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Benchmark History").strong().size(12.5));
                if !bstate.history.is_empty() && ui.small_button("Clear History").clicked() {
                    hub.benchmarks.clear_history();
                }
            });
            ui.add_space(4.0);
            if bstate.history.is_empty() {
                ui.label(
                    egui::RichText::new("Run any benchmark above to compare results here.")
                        .color(p.text_dim),
                );
            } else {
                for r in &bstate.history {
                    egui::Frame::none()
                        .fill(p.card_alt)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .rounding(4.0)
                        .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge_pill(ui, &r.kind, p.accent);
                                ui.label(
                                    egui::RichText::new(&r.primary_value)
                                        .font(mono(12.0))
                                        .strong()
                                        .color(p.green),
                                );
                                badge_pill(ui, &format!("Score {}", r.score), p.purple);
                                ui.label(
                                    egui::RichText::new(&r.detail)
                                        .size(10.5)
                                        .color(p.text_muted),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} ({} ms)",
                                                r.timestamp, r.duration_ms
                                            ))
                                            .font(mono(9.5))
                                            .color(p.text_dim),
                                        );
                                    },
                                );
                            });
                        });
                    ui.add_space(3.0);
                }
            }
        });
    });
}

fn hdr(ui: &mut egui::Ui, p: &ThemePalette, text: &str, w: f32) {
    ui.add_sized(
        [w, 18.0],
        egui::Label::new(egui::RichText::new(text).font(mono(10.0)).color(p.text_muted)),
    );
}

fn mono_cell(ui: &mut egui::Ui, text: &str, w: f32, color: egui::Color32) {
    ui.add_sized(
        [w, 19.0],
        egui::Label::new(egui::RichText::new(text).font(mono(10.0)).color(color)).truncate(),
    );
}

fn kv(ui: &mut egui::Ui, p: &ThemePalette, k: &str, v: &str) {
    ui.label(egui::RichText::new(k).size(11.5).color(p.text_muted));
    ui.label(egui::RichText::new(v).font(mono(11.0)).color(p.text));
    ui.end_row();
}

#[allow(clippy::too_many_arguments)]
fn sort_btn<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    cur: &mut T,
    asc: &mut bool,
    col: T,
    label: &str,
    w: f32,
    default_asc: bool,
) {
    let active = *cur == col;
    let txt = if active {
        format!("{label} {}", if *asc { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    let resp = ui.add_sized(
        [w, 18.0],
        egui::Button::new(
            egui::RichText::new(txt)
                .font(mono(10.0))
                .color(if active { p.accent } else { p.text_muted }),
        )
        .frame(false),
    );
    if resp.clicked() {
        if active {
            *asc = !*asc;
        } else {
            *cur = col;
            *asc = default_asc;
        }
    }
}

fn draw_status_banner(ui: &mut egui::Ui, p: &ThemePalette, state: &mut SystemViewsState) {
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
}

fn csv_esc(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn csv_export_path(prefix: &str) -> PathBuf {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    path.push(format!(
        "{prefix}_{}.csv",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    path
}

fn export_app_history_csv(rows: &[&crate::core::app_history::AppHistoryEntry]) -> std::io::Result<String> {
    let path = csv_export_path("rustytrace_app_history");
    let mut out = String::from(
        "app,exe_path,cpu_seconds,peak_memory_bytes,net_sent_bytes,net_recv_bytes,connections_seen,unique_ips,disk_read_bytes,disk_write_bytes,active_seconds\n",
    );
    for e in rows {
        out.push_str(&format!(
            "{},{},{:.2},{},{},{},{},{},{},{},{:.0}\n",
            csv_esc(&e.display_name),
            csv_esc(&e.exe_path),
            e.cpu_seconds,
            e.peak_memory_bytes,
            e.net_sent_bytes,
            e.net_recv_bytes,
            e.connections_seen,
            e.remote_ips.len(),
            e.disk_read_bytes,
            e.disk_write_bytes,
            e.active_seconds,
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}

fn export_services_csv(rows: &[&crate::platform::ServiceEntry]) -> std::io::Result<String> {
    let path = csv_export_path("rustytrace_services");
    let mut out = String::from("name,display_name,status,running,pid,startup_type,description\n");
    for s in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_esc(&s.name),
            csv_esc(&s.display_name),
            csv_esc(&s.status),
            s.running,
            s.pid.map(|v| v.to_string()).unwrap_or_default(),
            csv_esc(&s.startup_type),
            csv_esc(&s.description),
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}

fn export_startup_csv(rows: &[&crate::platform::StartupEntry]) -> std::io::Result<String> {
    let path = csv_export_path("rustytrace_startup");
    let mut out = String::from("name,enabled,scope,command\n");
    for e in rows {
        out.push_str(&format!(
            "{},{},{},{}\n",
            csv_esc(&e.name),
            e.enabled,
            csv_esc(&e.scope),
            csv_esc(&e.command),
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}

fn export_installed_apps_csv(rows: &[&crate::platform::InstalledApp]) -> std::io::Result<String> {
    let path = csv_export_path("rustytrace_installed_apps");
    let mut out = String::from("name,version,publisher,size_kb,install_date,install_location\n");
    for a in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_esc(&a.name),
            csv_esc(&a.version),
            csv_esc(&a.publisher),
            a.size_kb.map(|v| v.to_string()).unwrap_or_default(),
            csv_esc(&a.install_date),
            csv_esc(&a.install_location),
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}
