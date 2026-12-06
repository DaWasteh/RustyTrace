//! System management and hardware views:
//! - App History (cumulative per-app CPU/RAM/Disk/Network/IPs)
//! - Services (Windows SCM / Linux systemd / macOS launchctl)
//! - Startup Apps (Ordered Delayed Autostart Sequence + OS Registry Run / StartupApproved / XDG / LaunchAgents)
//! - Storage & SMART + Async Directory Treemap Analyzer
//! - Users & Installed Applications
//! - Hardware Info & Integrated Benchmarks
use crate::core::affinity_rules::AffinityPreset;
use crate::core::startup_queue::{
    format_delay_secs, DelayMode, StartupItemRunStatus, StartupQueueConfig, StartupQueueItem,
    MAX_INITIAL_DELAY_SECS, MAX_ITEM_DELAY_SECS,
};
use crate::platform::ServiceAction;
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::tricorder::autostart::{
    detect_os_autostart_kind, set_os_autostart_full, AutostartKind,
};
use crate::tricorder::config::TricorderConfig;
use crate::ui::charts::{
    badge_pill, draw_disk_treemap, format_bytes, format_cpu_time, format_time_hms, format_uptime,
    section_heading, segmented_bar,
};
use crate::ui::theme::{best_text_on, mono, with_alpha, ThemePalette};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StartupSubTab {
    #[default]
    DelayedSequence,
    OsEntries,
}

/// Modal editor draft for adding or editing a delayed startup sequence item.
#[derive(Debug, Clone)]
pub struct StartupItemEditor {
    pub editing_id: Option<String>,
    pub name: String,
    pub command: String,
    pub args: String,
    pub working_dir: String,
    pub delay_secs: u32,
    pub enabled: bool,
    pub run_elevated: bool,
    pub affinity: AffinityPreset,
    pub custom_mask_hex: String,
    pub source_startup_id: Option<String>,
    pub error_msg: Option<String>,
}

impl StartupItemEditor {
    pub fn new_empty(default_delay_secs: u32) -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            command: String::new(),
            args: String::new(),
            working_dir: String::new(),
            delay_secs: default_delay_secs.min(MAX_ITEM_DELAY_SECS),
            enabled: true,
            run_elevated: false,
            affinity: AffinityPreset::All,
            custom_mask_hex: "0xFF".to_string(),
            source_startup_id: None,
            error_msg: None,
        }
    }

    pub fn from_item(item: &StartupQueueItem) -> Self {
        let hex = match item.affinity {
            AffinityPreset::Custom { mask } => format!("0x{mask:X}"),
            _ => "0xFF".to_string(),
        };
        Self {
            editing_id: Some(item.id.clone()),
            name: item.name.clone(),
            command: item.command.clone(),
            args: item.args.clone(),
            working_dir: item.working_dir.clone(),
            delay_secs: item.delay_secs,
            enabled: item.enabled,
            run_elevated: item.run_elevated,
            affinity: item.affinity,
            custom_mask_hex: hex,
            source_startup_id: item.source_startup_id.clone(),
            error_msg: None,
        }
    }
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
    pub startup_tab: StartupSubTab,
    pub startup_search: String,
    pub focus_startup_search: bool,
    pub startup_queue: StartupQueueConfig,
    pub startup_queue_loaded: bool,
    pub startup_editor: Option<StartupItemEditor>,
    pub startup_os_autostart: Option<AutostartKind>,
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
            startup_tab: StartupSubTab::DelayedSequence,
            startup_search: String::new(),
            focus_startup_search: false,
            startup_queue: StartupQueueConfig::default(),
            startup_queue_loaded: false,
            startup_editor: None,
            startup_os_autostart: None,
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

// ── 3. Startup Apps & Ordered Delayed Autostart Sequence ────────────────────

fn save_startup_queue(state: &mut SystemViewsState, tc_cfg: &TricorderConfig, sync_os_hook: bool) {
    if let Err(e) = state.startup_queue.save_default() {
        state.status_msg = Some((false, format!("Could not save startup sequence: {e}")));
        return;
    }
    if sync_os_hook && state.startup_os_autostart.is_some_and(AutostartKind::is_enabled) {
        let run_flag =
            state.startup_queue.auto_run_on_login && !state.startup_queue.items.is_empty();
        let elevated = state
            .startup_os_autostart
            .map_or(tc_cfg.autostart_elevated, AutostartKind::is_elevated);
        if let Err(e) = set_os_autostart_full(
            true,
            elevated,
            tc_cfg.autostart_mode,
            tc_cfg.autostart_open_tricorder,
            tc_cfg.autostart_delay_secs,
            run_flag,
        ) {
            state.status_msg = Some((
                false,
                format!("Saved sequence, but could not refresh OS login hook: {e}"),
            ));
        }
    }
}

fn parse_hex_or_dec_mask(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Enter a non-zero CPU affinity bitmask (e.g. 0x55 or 0xFF).".to_string());
    }
    let val = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex.trim(), 16)
            .map_err(|_| format!("Invalid hexadecimal affinity mask '{s}'"))?
    } else if s.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
        u64::from_str_radix(s, 16)
            .map_err(|_| format!("Invalid hexadecimal affinity mask '{s}'"))?
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("Invalid CPU affinity mask '{s}' (use 0x... hex)"))?
    };
    if val == 0 {
        return Err("Affinity mask must select at least one CPU core.".to_string());
    }
    Ok(val)
}

pub fn render_startup_apps(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
    tc_cfg: &mut TricorderConfig,
) {
    if !snap.startup_loaded && !state.startup_requested {
        state.startup_requested = true;
        hub.send(HubCommand::RefreshStartup);
    }
    if !state.startup_queue_loaded {
        state.startup_queue = StartupQueueConfig::load_default();
        state.startup_queue_loaded = true;
    }
    if state.focus_startup_search && state.startup_tab == StartupSubTab::DelayedSequence {
        state.startup_tab = StartupSubTab::OsEntries;
    }
    if state.startup_os_autostart.is_none()
        || (tc_cfg.autostart && state.startup_os_autostart == Some(AutostartKind::None))
        || (tc_cfg.autostart_elevated
            && state.startup_os_autostart == Some(AutostartKind::Standard))
    {
        state.startup_os_autostart = Some(detect_os_autostart_kind());
    }

    let run_snap = hub.startup_queue.snapshot();
    let seq_count = state.startup_queue.items.len();
    let os_count = snap.startup_apps.len();
    let mut do_export = false;
    let mut queue_dirty = false;
    let mut sync_os_hook = false;

    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            section_heading(ui, p, "Startup Applications", None);
            ui.selectable_value(
                &mut state.startup_tab,
                StartupSubTab::DelayedSequence,
                format!("Delayed Sequence ({seq_count})"),
            );
            ui.selectable_value(
                &mut state.startup_tab,
                StartupSubTab::OsEntries,
                format!("OS Startup Entries ({os_count})"),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                match state.startup_tab {
                    StartupSubTab::DelayedSequence => {
                        if run_snap.running {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Stop")
                                            .strong()
                                            .color(best_text_on(p.red)),
                                    )
                                    .fill(p.red),
                                )
                                .on_hover_text("Cancel remaining delayed launches")
                                .clicked()
                            {
                                hub.startup_queue.cancel();
                            }
                            if ui
                                .button("Skip Wait")
                                .on_hover_text("Launch the currently waiting app immediately")
                                .clicked()
                            {
                                hub.startup_queue.skip_current_wait();
                            }
                        } else {
                            let enabled_n = state.startup_queue.enabled_count();
                            let run_btn = ui.add_enabled(
                                enabled_n > 0,
                                egui::Button::new(
                                    egui::RichText::new("Run Sequence")
                                        .strong()
                                        .color(if enabled_n > 0 {
                                            best_text_on(p.accent)
                                        } else {
                                            p.text_dim
                                        }),
                                )
                                .fill(if enabled_n > 0 { p.accent } else { p.card_alt }),
                            );
                            if run_btn
                                .on_hover_text("Run all enabled apps in order with their configured delays")
                                .clicked()
                            {
                                match hub.startup_queue.start_sequence(
                                    state.startup_queue.clone(),
                                    snap.cpu_topology.clone(),
                                ) {
                                    Ok(n) => {
                                        state.status_msg = Some((
                                            true,
                                            format!("Started delayed sequence ({n} app(s))"),
                                        ));
                                    }
                                    Err(e) => state.status_msg = Some((false, e)),
                                }
                            }
                        }
                        if ui
                            .button("+ Add App")
                            .on_hover_text("Add an application to the ordered delayed startup sequence")
                            .clicked()
                        {
                            let def_delay = if state.startup_queue.items.is_empty() { 0 } else { 5 };
                            state.startup_editor = Some(StartupItemEditor::new_empty(def_delay));
                        }
                        if !run_snap.running
                            && (run_snap.finished || !run_snap.statuses.is_empty())
                            && ui.small_button("Clear Status").clicked()
                        {
                            hub.startup_queue.clear_status();
                        }
                    }
                    StartupSubTab::OsEntries => {
                        if ui.button("Refresh").clicked() {
                            state.startup_os_autostart = Some(detect_os_autostart_kind());
                            hub.send(HubCommand::RefreshStartup);
                        }
                        if ui.button("Export CSV").clicked() {
                            do_export = true;
                        }
                    }
                }
            });
        });

        ui.add_space(4.0);
        match state.startup_tab {
            StartupSubTab::DelayedSequence => {
                let enabled_n = state.startup_queue.enabled_count();
                let total_s = state.startup_queue.total_duration_secs();
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Timing:").size(10.5).color(p.text_muted));
                    ui.add_enabled_ui(!run_snap.running, |ui| {
                        if ui
                            .selectable_value(
                                &mut state.startup_queue.delay_mode,
                                DelayMode::Sequential,
                                DelayMode::Sequential.label(),
                            )
                            .on_hover_text(DelayMode::Sequential.short_hint())
                            .changed()
                        {
                            queue_dirty = true;
                        }
                        if ui
                            .selectable_value(
                                &mut state.startup_queue.delay_mode,
                                DelayMode::Absolute,
                                DelayMode::Absolute.label(),
                            )
                            .on_hover_text(DelayMode::Absolute.short_hint())
                            .changed()
                        {
                            queue_dirty = true;
                        }
                        ui.separator();
                        ui.label(
                            egui::RichText::new("Initial wait:")
                                .size(10.5)
                                .color(p.text_muted),
                        );
                        if ui
                            .add(
                                egui::DragValue::new(&mut state.startup_queue.initial_delay_secs)
                                    .range(0..=MAX_INITIAL_DELAY_SECS)
                                    .speed(0.5)
                                    .suffix(" s"),
                            )
                            .on_hover_text("Grace delay before step #1 begins counting down")
                            .changed()
                        {
                            queue_dirty = true;
                        }
                    });
                    ui.separator();
                    badge_pill(
                        ui,
                        &format!("{enabled_n} active · {}", format_delay_secs(total_s)),
                        if enabled_n > 0 { p.cyan } else { p.text_dim },
                    );
                    ui.separator();
                    if ui
                        .checkbox(&mut state.startup_queue.auto_run_on_login, "Auto-run at login")
                        .on_hover_text(
                            "Automatically execute this sequence when RustyTrace launches at OS login (--run-startup-queue)",
                        )
                        .changed()
                    {
                        queue_dirty = true;
                        sync_os_hook = true;
                    }

                    let os_kind = state.startup_os_autostart.unwrap_or(AutostartKind::None);
                    if os_kind.is_enabled() {
                        let hook_label = if os_kind.is_elevated() {
                            "LOGIN HOOK ON (ADMIN)"
                        } else {
                            "LOGIN HOOK ON"
                        };
                        badge_pill(ui, hook_label, p.green);
                        if tc_cfg.autostart_delay_secs > 0 {
                            badge_pill(
                                ui,
                                &format!("App +{}s", tc_cfg.autostart_delay_secs),
                                p.text_dim,
                            );
                        }
                    } else {
                        badge_pill(ui, "LOGIN HOOK OFF", p.amber);
                        if ui
                            .small_button("Enable Login Autostart")
                            .on_hover_text(
                                "Register RustyTrace per-user login autostart with --run-startup-queue so this sequence runs automatically after login (for elevated Admin login autostart, see Settings)",
                            )
                            .clicked()
                        {
                            let run_flag = state.startup_queue.auto_run_on_login;
                            let want_elev = cfg!(windows) && tc_cfg.autostart_elevated;
                            match set_os_autostart_full(
                                true,
                                want_elev,
                                tc_cfg.autostart_mode,
                                tc_cfg.autostart_open_tricorder,
                                tc_cfg.autostart_delay_secs,
                                run_flag,
                            ) {
                                Ok(()) => {
                                    tc_cfg.autostart = true;
                                    tc_cfg.autostart_elevated = want_elev;
                                    let _ = tc_cfg.save_default();
                                    state.startup_os_autostart = Some(detect_os_autostart_kind());
                                    state.status_msg = Some((
                                        true,
                                        "Enabled RustyTrace login autostart with delayed sequence hook."
                                            .to_string(),
                                    ));
                                }
                                Err(e) => {
                                    state.status_msg = Some((
                                        false,
                                        format!("Could not register login autostart: {e}"),
                                    ));
                                }
                            }
                        }
                    }
                });
            }
            StartupSubTab::OsEntries => {
                ui.horizontal_wrapped(|ui| {
                    let sr = ui.add(
                        egui::TextEdit::singleline(&mut state.startup_search)
                            .hint_text("Search name, command, or scope...")
                            .desired_width(260.0),
                    );
                    if state.focus_startup_search {
                        sr.request_focus();
                        state.focus_startup_search = false;
                    }
                    if !state.startup_search.is_empty() && ui.small_button("×").clicked() {
                        state.startup_search.clear();
                    }
                    ui.label(
                        egui::RichText::new(
                            "Tip: click 'Delay +' on any entry to move it into your ordered Delayed Sequence.",
                        )
                        .size(10.0)
                        .color(p.text_dim),
                    );
                });
            }
        }
        draw_status_banner(ui, p, state);
    });

    if queue_dirty {
        save_startup_queue(state, tc_cfg, sync_os_hook);
    }

    ui.add_space(6.0);
    match state.startup_tab {
        StartupSubTab::DelayedSequence => {
            render_delayed_sequence_body(ui, p, snap, hub, state, tc_cfg, &run_snap);
        }
        StartupSubTab::OsEntries => {
            render_os_startup_entries_body(ui, p, snap, hub, state, tc_cfg, do_export);
        }
    }

    draw_startup_item_editor_modal(ctx, p, snap, state, tc_cfg);
}

fn render_delayed_sequence_body(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
    tc_cfg: &TricorderConfig,
    run_snap: &crate::core::startup_queue::StartupQueueRunSnapshot,
) {
    // Live execution / result progress banner
    if run_snap.running || run_snap.finished {
        let banner_col = if run_snap.running {
            p.accent
        } else if run_snap.cancelled {
            p.amber
        } else if run_snap.failed_count > 0 {
            p.red
        } else {
            p.green
        };
        let frac = if run_snap.finished {
            if run_snap.total_steps > 0 {
                run_snap.completed_steps as f32 / run_snap.total_steps as f32
            } else {
                1.0
            }
        } else if run_snap.total_planned_secs > 0 {
            (run_snap.elapsed_secs / run_snap.total_planned_secs as f32).clamp(0.02, 0.99)
        } else if run_snap.total_steps > 0 {
            (run_snap.completed_steps as f32 / run_snap.total_steps as f32).clamp(0.05, 0.99)
        } else {
            0.0
        };
        p.card_frame_compact().show(ui, |ui| {
            segmented_bar(
                ui,
                p,
                22.0,
                frac,
                banner_col,
                &run_snap.active_label,
                &format!(
                    "{}/{}  ·  {:.1}s",
                    run_snap.completed_steps, run_snap.total_steps, run_snap.elapsed_secs
                ),
            );
        });
        ui.add_space(6.0);
    }

    let plan = state.startup_queue.execution_plan();

    // Compact execution timeline strip
    if !plan.is_empty() {
        p.card_frame_compact().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("ORDER")
                        .font(mono(9.0))
                        .strong()
                        .color(p.text_dim),
                );
                if state.startup_queue.initial_delay_secs > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "wait {} ->",
                            format_delay_secs(state.startup_queue.initial_delay_secs)
                        ))
                        .font(mono(9.0))
                        .color(p.text_muted),
                    );
                }
                let mut prev_off = state.startup_queue.initial_delay_secs;
                for (order_pos, &(item_idx, offset_s)) in plan.iter().enumerate() {
                    let item = &state.startup_queue.items[item_idx];
                    let delta = offset_s.saturating_sub(prev_off);
                    prev_off = offset_s;
                    if order_pos > 0 {
                        let arrow = if delta > 0 {
                            format!("+{} ->", format_delay_secs(delta))
                        } else {
                            "->".to_string()
                        };
                        ui.label(egui::RichText::new(arrow).font(mono(9.0)).color(p.text_dim));
                    }
                    let chip_col = match run_snap.statuses.get(&item.id) {
                        Some(StartupItemRunStatus::Waiting { .. }) => p.cyan,
                        Some(StartupItemRunStatus::Launching) => p.accent,
                        Some(StartupItemRunStatus::Launched { .. }) => p.green,
                        Some(StartupItemRunStatus::Failed { .. }) => p.red,
                        Some(StartupItemRunStatus::Cancelled) => p.amber,
                        _ => p.border,
                    };
                    egui::Frame::none()
                        .fill(if chip_col == p.border {
                            p.card_alt
                        } else {
                            with_alpha(chip_col, if p.is_light { 36 } else { 48 })
                        })
                        .stroke(Stroke::new(1.0_f32, chip_col))
                        .rounding(4.0)
                        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "#{} {} · T+{}",
                                    order_pos + 1,
                                    item.name,
                                    format_delay_secs(offset_s)
                                ))
                                .font(mono(9.5))
                                .color(p.text),
                            );
                        });
                }
            });
        });
        ui.add_space(6.0);
    }

    let mut move_up_idx: Option<usize> = None;
    let mut move_dn_idx: Option<usize> = None;
    let mut delete_idx: Option<usize> = None;
    let mut edit_item: Option<StartupQueueItem> = None;
    let mut test_item: Option<StartupQueueItem> = None;
    let mut dirty = false;
    let total_items = state.startup_queue.items.len();
    let mode = state.startup_queue.delay_mode;
    let offsets: std::collections::HashMap<String, u32> = state
        .startup_queue
        .schedule_offsets()
        .into_iter()
        .collect();

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("startup_seq_scroll")
                .max_height(ui.available_height().max(220.0))
                .show(ui, |ui| {
                    if state.startup_queue.items.is_empty() {
                        ui.add_space(36.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("No apps in the delayed startup sequence yet.")
                                    .size(13.5)
                                    .strong()
                                    .color(p.text),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Add apps here or adopt entries from OS Startup Entries to launch them one-by-one with custom delays and optional CPU / No-SMT affinity.",
                                )
                                .size(11.0)
                                .color(p.text_muted),
                            );
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                // Center pair of action buttons cleanly
                                let total_w = 324.0_f32;
                                let pad = ((ui.available_width() - total_w) * 0.5).max(0.0);
                                ui.add_space(pad);
                                if ui.button("+ Add Application...").clicked() {
                                    state.startup_editor = Some(StartupItemEditor::new_empty(0));
                                }
                                if ui.button("Browse OS Startup Entries >").clicked() {
                                    state.startup_tab = StartupSubTab::OsEntries;
                                }
                            });
                        });
                        ui.add_space(36.0);
                        return;
                    }

                    for (i, item) in state.startup_queue.items.iter_mut().enumerate() {
                        let is_active = run_snap.active_item_id.as_deref() == Some(item.id.as_str());
                        let row_fill = if is_active {
                            p.row_selected
                        } else {
                            p.row_bg(false, false, i % 2 == 1)
                        };
                        let planned_off = offsets.get(&item.id).copied();
                        let st = run_snap.statuses.get(&item.id).cloned();

                        egui::Frame::none()
                            .fill(row_fill)
                            .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    // Step number & reorder controls
                                    ui.add_sized(
                                        [28.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(format!("#{}", i + 1))
                                                .font(mono(10.5))
                                                .strong()
                                                .color(if item.enabled {
                                                    p.accent
                                                } else {
                                                    p.text_dim
                                                }),
                                        ),
                                    );
                                    ui.add_enabled_ui(!run_snap.running, |ui| {
                                        if ui
                                            .add_enabled(
                                                i > 0,
                                                egui::Button::new(
                                                    egui::RichText::new("▲").font(mono(9.0)),
                                                )
                                                .min_size(Vec2::new(20.0, 18.0)),
                                            )
                                            .on_hover_text("Move earlier in startup order")
                                            .clicked()
                                        {
                                            move_up_idx = Some(i);
                                        }
                                        if ui
                                            .add_enabled(
                                                i + 1 < total_items,
                                                egui::Button::new(
                                                    egui::RichText::new("▼").font(mono(9.0)),
                                                )
                                                .min_size(Vec2::new(20.0, 18.0)),
                                            )
                                            .on_hover_text("Move later in startup order")
                                            .clicked()
                                        {
                                            move_dn_idx = Some(i);
                                        }
                                        if ui
                                            .checkbox(&mut item.enabled, "")
                                            .on_hover_text("Enable or skip this step in the sequence")
                                            .changed()
                                        {
                                            dirty = true;
                                        }
                                    });

                                    // Reserve fixed space on the right for delay, offset & action buttons
                                    let right_reserve = 305.0_f32;
                                    let info_w = (ui.available_width() - right_reserve).max(120.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(info_w, 34.0),
                                        egui::Layout::top_down(egui::Align::LEFT),
                                        |ui| {
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&item.name)
                                                            .strong()
                                                            .size(12.0)
                                                            .color(if item.enabled {
                                                                p.text
                                                            } else {
                                                                p.text_muted
                                                            }),
                                                    )
                                                    .truncate(),
                                                );
                                                if item.run_elevated {
                                                    badge_pill(ui, "ADMIN", p.amber);
                                                }
                                                if !item.affinity.is_default() {
                                                    badge_pill(
                                                        ui,
                                                        &item.affinity.short_label(&snap.cpu_topology),
                                                        p.cyan,
                                                    );
                                                }
                                                if item.source_startup_id.is_some() {
                                                    badge_pill(ui, "OS", p.purple);
                                                }
                                                if let Some(ref s) = st {
                                                    draw_item_run_status_badge(ui, p, s);
                                                }
                                            });
                                            let full_cmd = item.full_command_display();
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&full_cmd)
                                                        .font(mono(9.5))
                                                        .color(p.text_dim),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(full_cmd);
                                        },
                                    );

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add_enabled(
                                                    !run_snap.running,
                                                    egui::Button::new("×").small(),
                                                )
                                                .on_hover_text("Remove from delayed sequence")
                                                .clicked()
                                            {
                                                delete_idx = Some(i);
                                            }
                                            if ui
                                                .add_enabled(
                                                    !run_snap.running,
                                                    egui::Button::new("Edit").small(),
                                                )
                                                .clicked()
                                            {
                                                edit_item = Some(item.clone());
                                            }
                                            if ui
                                                .small_button("Test")
                                                .on_hover_text("Launch this app immediately")
                                                .clicked()
                                            {
                                                test_item = Some(item.clone());
                                            }
                                            if let Some(off) = planned_off {
                                                badge_pill(
                                                    ui,
                                                    &format!("T+{}", format_delay_secs(off)),
                                                    p.text_dim,
                                                );
                                            } else {
                                                badge_pill(ui, "SKIP", p.text_dim);
                                            }
                                            let prefix = match mode {
                                                DelayMode::Sequential => "+",
                                                DelayMode::Absolute => "@",
                                            };
                                            ui.add_enabled_ui(!run_snap.running, |ui| {
                                                if ui
                                                    .add(
                                                        egui::DragValue::new(&mut item.delay_secs)
                                                            .range(0..=MAX_ITEM_DELAY_SECS)
                                                            .speed(0.5)
                                                            .prefix(prefix)
                                                            .suffix(" s"),
                                                    )
                                                    .on_hover_text(match mode {
                                                        DelayMode::Sequential => {
                                                            "Seconds to wait after previous app before launching"
                                                        }
                                                        DelayMode::Absolute => {
                                                            "Seconds after sequence start (+ initial wait)"
                                                        }
                                                    })
                                                    .changed()
                                                {
                                                    dirty = true;
                                                }
                                            });
                                        },
                                    );
                                });
                            });
                    }
                });
        });

    if let Some(idx) = move_up_idx {
        if state.startup_queue.move_up(idx) {
            dirty = true;
        }
    }
    if let Some(idx) = move_dn_idx {
        if state.startup_queue.move_down(idx) {
            dirty = true;
        }
    }
    if let Some(idx) = delete_idx {
        if idx < state.startup_queue.items.len() {
            let removed = state.startup_queue.items.remove(idx);
            dirty = true;
            state.status_msg = Some((
                true,
                format!("Removed '{}' from delayed startup sequence", removed.name),
            ));
        }
    }
    if let Some(item) = edit_item {
        state.startup_editor = Some(StartupItemEditor::from_item(&item));
    }
    if let Some(item) = test_item {
        state.status_msg = Some((true, format!("Launching '{}'...", item.name)));
        hub.startup_queue
            .launch_single_now(item, snap.cpu_topology.clone());
    }
    if dirty {
        save_startup_queue(state, tc_cfg, delete_idx.is_some());
    }
}

fn draw_item_run_status_badge(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    status: &StartupItemRunStatus,
) {
    match status {
        StartupItemRunStatus::Idle => {}
        StartupItemRunStatus::Waiting { remaining_secs, .. } => {
            badge_pill(ui, &format!("WAIT {remaining_secs:.1}s"), p.cyan);
        }
        StartupItemRunStatus::Launching => {
            badge_pill(ui, "LAUNCHING", p.accent);
        }
        StartupItemRunStatus::Launched {
            pid,
            elapsed_secs,
            affinity_note,
        } => {
            let txt = match pid {
                Some(id) => format!("OK · PID {id}"),
                None => "LAUNCHED".to_string(),
            };
            let tip = match affinity_note {
                Some(note) => format!("Launched at +{elapsed_secs:.1}s · affinity: {note}"),
                None => format!("Launched at +{elapsed_secs:.1}s"),
            };
            ui.horizontal(|ui| {
                badge_pill(ui, &txt, p.green);
            })
            .response
            .on_hover_text(tip);
        }
        StartupItemRunStatus::Skipped => {
            badge_pill(ui, "SKIPPED", p.text_dim);
        }
        StartupItemRunStatus::Failed { error } => {
            ui.horizontal(|ui| {
                badge_pill(ui, "FAILED", p.red);
            })
            .response
            .on_hover_text(error);
        }
        StartupItemRunStatus::Cancelled => {
            badge_pill(ui, "CANCELLED", p.amber);
        }
    }
}

fn render_os_startup_entries_body(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut SystemViewsState,
    tc_cfg: &TricorderConfig,
    do_export: bool,
) {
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
            Ok(path) => Some((
                true,
                format!("Exported {} startup item(s) to {path}", rows.len()),
            )),
            Err(e) => Some((false, format!("Export failed: {e}"))),
        };
    }

    let mut adopt_req: Option<(crate::platform::StartupEntry, bool)> = None;

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("startup_os_scroll")
                .max_height(ui.available_height().max(220.0))
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.add_space(20.0);
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                egui::RichText::new("No startup items found.").color(p.text_muted),
                            );
                        });
                        return;
                    }
                    for (i, e) in rows.iter().enumerate() {
                        let already_in_seq = state.startup_queue.contains_source_id(&e.id);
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
                                    let right_reserve = 300.0_f32;
                                    let text_w = (ui.available_width() - right_reserve).max(120.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(text_w, 34.0),
                                        egui::Layout::top_down(egui::Align::LEFT),
                                        |ui| {
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&e.name)
                                                            .strong()
                                                            .size(12.0)
                                                            .color(if e.enabled {
                                                                p.text
                                                            } else {
                                                                p.text_muted
                                                            }),
                                                    )
                                                    .truncate(),
                                                );
                                                if already_in_seq {
                                                    badge_pill(ui, "IN SEQUENCE", p.cyan);
                                                }
                                            });
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&e.command)
                                                        .font(mono(9.5))
                                                        .color(p.text_dim),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&e.command);
                                        },
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if e.can_toggle {
                                                let lbl =
                                                    if e.enabled { "Disable" } else { "Enable" };
                                                if ui.small_button(lbl).clicked() {
                                                    hub.send(HubCommand::ToggleStartup {
                                                        entry: (*e).clone(),
                                                        enable: !e.enabled,
                                                    });
                                                }
                                            }
                                            ui.menu_button(
                                                egui::RichText::new("Delay +").size(11.0),
                                                |ui| {
                                                    if e.can_toggle
                                                        && e.enabled
                                                        && ui
                                                            .button("Adopt & Disable OS Entry")
                                                            .on_hover_text(
                                                                "Add to Delayed Sequence and disable the original OS entry non-destructively so it does not start twice",
                                                            )
                                                            .clicked()
                                                    {
                                                        adopt_req = Some(((*e).clone(), true));
                                                        ui.close_menu();
                                                    }
                                                    if ui
                                                        .button("Copy to Sequence (Keep OS Entry)")
                                                        .clicked()
                                                    {
                                                        adopt_req = Some(((*e).clone(), false));
                                                        ui.close_menu();
                                                    }
                                                },
                                            );
                                            badge_pill(ui, &e.scope, p.accent);
                                        },
                                    );
                                });
                            });
                    }
                });
        });

    if let Some((entry, disable_os)) = adopt_req {
        let default_delay = if state.startup_queue.items.is_empty() {
            0
        } else {
            5
        };
        let item = StartupQueueItem::from_startup_entry(&entry, default_delay);
        let item_name = item.name.clone();
        state.startup_queue.items.push(item);
        save_startup_queue(state, tc_cfg, true);
        if disable_os {
            hub.send(HubCommand::ToggleStartup {
                entry,
                enable: false,
            });
            state.status_msg = Some((
                true,
                format!(
                    "Adopted '{item_name}' into Delayed Sequence (+{default_delay}s) and disabled OS entry"
                ),
            ));
        } else {
            state.status_msg = Some((
                true,
                format!("Copied '{item_name}' to Delayed Sequence (+{default_delay}s)"),
            ));
        }
        state.startup_tab = StartupSubTab::DelayedSequence;
    }
}

fn draw_startup_item_editor_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    state: &mut SystemViewsState,
    tc_cfg: &TricorderConfig,
) {
    let Some(mut ed) = state.startup_editor.take() else {
        return;
    };
    let mut keep_open = true;
    let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut saved_item: Option<StartupQueueItem> = None;
    let title = if ed.editing_id.is_some() {
        "Edit Delayed Startup App"
    } else {
        "Add App to Delayed Startup Sequence"
    };
    let topo = &snap.cpu_topology;

    egui::Window::new(title)
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .min_width(470.0)
        .max_width(560.0)
        .show(ctx, |ui| {
            // Quick pick from currently running executables
            let mut running_apps: Vec<(String, String)> = Vec::new();
            let mut seen_exe = std::collections::HashSet::new();
            for pr in &snap.processes {
                if !pr.exe_path.is_empty() && seen_exe.insert(pr.exe_path.to_ascii_lowercase()) {
                    running_apps.push((pr.name.clone(), pr.exe_path.clone()));
                }
            }
            running_apps.sort_by_key(|a| a.0.to_lowercase());

            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Quick fill:")
                        .size(10.5)
                        .color(p.text_muted),
                );
                if ui.small_button("Browse...").clicked() {
                    if let Some(picked) = crate::platform::pick_executable_file() {
                        if ed.name.trim().is_empty() {
                            ed.name = std::path::Path::new(&picked)
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("App")
                                .to_string();
                        }
                        ed.command = picked;
                        ed.error_msg = None;
                    }
                }
                ui.menu_button(
                    egui::RichText::new("Running Process ▼").font(mono(10.0)),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(240.0)
                            .show(ui, |ui| {
                                if running_apps.is_empty() {
                                    ui.label(
                                        egui::RichText::new("No process paths available.")
                                            .color(p.text_muted),
                                    );
                                }
                                for (pname, pexe) in &running_apps {
                                    if ui.button(pname).on_hover_text(pexe).clicked() {
                                        ed.name = std::path::Path::new(pname)
                                            .file_stem()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or(pname)
                                            .to_string();
                                        ed.command = pexe.clone();
                                        ed.error_msg = None;
                                        ui.close_menu();
                                    }
                                }
                            });
                    },
                );
            });

            ui.add_space(6.0);
            egui::Grid::new("startup_item_editor_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Display name:");
                    ui.add(
                        egui::TextEdit::singleline(&mut ed.name)
                            .hint_text("e.g. Discord, OBS Studio")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label("Executable:");
                    ui.add(
                        egui::TextEdit::singleline(&mut ed.command)
                            .hint_text(r"C:\Path\To\App.exe or shortcut.lnk")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label("Arguments:");
                    ui.add(
                        egui::TextEdit::singleline(&mut ed.args)
                            .hint_text("Optional flags, e.g. --minimized")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label("Working dir:");
                    ui.add(
                        egui::TextEdit::singleline(&mut ed.working_dir)
                            .hint_text("Optional (defaults to executable folder)")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label("Delay:");
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::DragValue::new(&mut ed.delay_secs)
                                .range(0..=MAX_ITEM_DELAY_SECS)
                                .speed(1.0)
                                .suffix(" s"),
                        );
                        for &preset_s in &[0u32, 5, 10, 15, 30, 60] {
                            let active = ed.delay_secs == preset_s;
                            if ui
                                .selectable_label(active, format!("{preset_s}s"))
                                .clicked()
                            {
                                ed.delay_secs = preset_s;
                            }
                        }
                    });
                    ui.end_row();

                    ui.label("CPU Affinity:");
                    ui.vertical(|ui| {
                        let is_custom = matches!(ed.affinity, AffinityPreset::Custom { .. });
                        egui::ComboBox::from_id_salt("startup_item_aff_cb")
                            .selected_text(ed.affinity.full_label(topo))
                            .width(290.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut ed.affinity,
                                    AffinityPreset::All,
                                    AffinityPreset::All.full_label(topo),
                                );
                                ui.selectable_value(
                                    &mut ed.affinity,
                                    AffinityPreset::PhysicalOnly,
                                    AffinityPreset::PhysicalOnly.full_label(topo),
                                );
                                if topo.is_hybrid && topo.p_cores > 0 && topo.e_cores > 0 {
                                    ui.selectable_value(
                                        &mut ed.affinity,
                                        AffinityPreset::PCoresOnly,
                                        AffinityPreset::PCoresOnly.full_label(topo),
                                    );
                                    if topo.has_smt_in_group0() {
                                        ui.selectable_value(
                                            &mut ed.affinity,
                                            AffinityPreset::PCoresPhysicalOnly,
                                            AffinityPreset::PCoresPhysicalOnly.full_label(topo),
                                        );
                                    }
                                    ui.selectable_value(
                                        &mut ed.affinity,
                                        AffinityPreset::ECoresOnly,
                                        AffinityPreset::ECoresOnly.full_label(topo),
                                    );
                                }
                                let custom_val = parse_hex_or_dec_mask(&ed.custom_mask_hex)
                                    .unwrap_or_else(|_| topo.physical_primary_mask());
                                if ui
                                    .selectable_label(is_custom, "Custom Hex Bitmask...")
                                    .clicked()
                                {
                                    ed.affinity = AffinityPreset::Custom { mask: custom_val };
                                    ed.custom_mask_hex = format!("0x{custom_val:X}");
                                }
                            });
                        if matches!(ed.affinity, AffinityPreset::Custom { .. }) {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Mask:").size(10.0).color(p.text_muted),
                                );
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut ed.custom_mask_hex)
                                            .font(mono(10.5))
                                            .desired_width(130.0),
                                    )
                                    .changed()
                                {
                                    if let Ok(m) = parse_hex_or_dec_mask(&ed.custom_mask_hex) {
                                        ed.affinity = AffinityPreset::Custom { mask: m };
                                        ed.error_msg = None;
                                    }
                                }
                                if let Ok(m) = parse_hex_or_dec_mask(&ed.custom_mask_hex) {
                                    let clamped = m & topo.all_logical_mask();
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{} core(s)",
                                            clamped.count_ones()
                                        ))
                                        .font(mono(9.5))
                                        .color(p.text_dim),
                                    );
                                }
                            });
                        }
                    });
                    ui.end_row();
                });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut ed.enabled, "Enabled in sequence");
                #[cfg(windows)]
                ui.checkbox(&mut ed.run_elevated, "Run as Administrator (UAC)");
            });

            if let Some(ref err) = ed.error_msg {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(err).size(10.5).color(p.red));
            }

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    if ed.command.trim().is_empty() {
                        ed.error_msg =
                            Some("Please enter or browse to an executable or command.".to_string());
                    } else if matches!(ed.affinity, AffinityPreset::Custom { .. }) {
                        match parse_hex_or_dec_mask(&ed.custom_mask_hex) {
                            Ok(m) => {
                                let mut it = StartupQueueItem {
                                    id: ed
                                        .editing_id
                                        .clone()
                                        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                                    name: ed.name.clone(),
                                    command: ed.command.clone(),
                                    args: ed.args.clone(),
                                    working_dir: ed.working_dir.clone(),
                                    delay_secs: ed.delay_secs,
                                    enabled: ed.enabled,
                                    run_elevated: ed.run_elevated,
                                    affinity: AffinityPreset::Custom { mask: m },
                                    source_startup_id: ed.source_startup_id.clone(),
                                };
                                it.sanitize();
                                saved_item = Some(it);
                            }
                            Err(e) => ed.error_msg = Some(e),
                        }
                    } else {
                        let mut it = StartupQueueItem {
                            id: ed
                                .editing_id
                                .clone()
                                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                            name: ed.name.clone(),
                            command: ed.command.clone(),
                            args: ed.args.clone(),
                            working_dir: ed.working_dir.clone(),
                            delay_secs: ed.delay_secs,
                            enabled: ed.enabled,
                            run_elevated: ed.run_elevated,
                            affinity: ed.affinity,
                            source_startup_id: ed.source_startup_id.clone(),
                        };
                        it.sanitize();
                        saved_item = Some(it);
                    }
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if let Some(item) = saved_item {
        let nm = item.name.clone();
        let is_new = ed.editing_id.is_none();
        if let Some(ref eid) = ed.editing_id {
            if let Some(slot) = state.startup_queue.items.iter_mut().find(|x| &x.id == eid) {
                *slot = item;
            }
        } else {
            state.startup_queue.items.push(item);
        }
        save_startup_queue(state, tc_cfg, is_new);
        state.status_msg = Some((
            true,
            if is_new {
                format!("Added '{nm}' to delayed startup sequence")
            } else {
                format!("Updated '{nm}' in delayed startup sequence")
            },
        ));
    } else if keep_open && !cancel {
        state.startup_editor = Some(ed);
    }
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
