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

pub struct SystemViewsState {
    pub history_search: String,
    pub svc_search: String,
    pub svc_running_only: bool,
    pub startup_search: String,
    pub apps_tab_users: bool,
    pub apps_search: String,
    pub scan_path: String,
    pub bench_dir: String,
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
            svc_search: String::new(),
            svc_running_only: false,
            startup_search: String::new(),
            apps_tab_users: false,
            apps_search: String::new(),
            scan_path: default_scan,
            bench_dir: default_bench,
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
            ui.add(
                egui::TextEdit::singleline(&mut state.history_search)
                    .hint_text("Filter app...")
                    .desired_width(210.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Reset History").clicked() {
                    hub.send(HubCommand::ResetAppHistory);
                }
            });
        });
    });

    ui.add_space(6.0);
    let q = state.history_search.trim().to_lowercase();
    let rows: Vec<_> = snap
        .app_history
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.display_name.to_lowercase().contains(&q)
                || e.exe_path.to_lowercase().contains(&q)
        })
        .collect();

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
                        hdr(ui, p, "Application", 190.0);
                        hdr(ui, p, "CPU Time", 90.0);
                        hdr(ui, p, "Peak RAM", 86.0);
                        hdr(ui, p, "Net Sent", 84.0);
                        hdr(ui, p, "Net Recv", 84.0);
                        hdr(ui, p, "Unique IPs", 76.0);
                        hdr(ui, p, "Disk Read", 84.0);
                        hdr(ui, p, "Disk Write", 84.0);
                        hdr(ui, p, "Active", 76.0);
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
                                        [190.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&e.display_name).size(11.5),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&e.exe_path);
                                    mono_cell(ui, &format_cpu_time(e.cpu_seconds), 90.0, p.accent);
                                    mono_cell(ui, &format_bytes(e.peak_memory_bytes), 86.0, p.purple);
                                    mono_cell(ui, &format_bytes(e.net_sent_bytes), 84.0, p.cyan);
                                    mono_cell(ui, &format_bytes(e.net_recv_bytes), 84.0, p.green);
                                    mono_cell(
                                        ui,
                                        &e.remote_ips.len().to_string(),
                                        76.0,
                                        if e.remote_ips.is_empty() { p.text_dim } else { p.text },
                                    );
                                    mono_cell(ui, &format_bytes(e.disk_read_bytes), 84.0, p.text_muted);
                                    mono_cell(ui, &format_bytes(e.disk_write_bytes), 84.0, p.text_muted);
                                    mono_cell(
                                        ui,
                                        &format_uptime(e.active_seconds as u64),
                                        76.0,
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
) {
    if !snap.services_loaded && !state.svc_requested {
        state.svc_requested = true;
        hub.send(HubCommand::RefreshServices);
    }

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
            ui.add(
                egui::TextEdit::singleline(&mut state.svc_search)
                    .hint_text("Search service name...")
                    .desired_width(220.0),
            );
            ui.checkbox(&mut state.svc_running_only, "Running only");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    hub.send(HubCommand::RefreshServices);
                }
                if !snap.elevated {
                    badge_pill(ui, "Admin needed to Start/Stop", p.amber);
                }
            });
        });
    });

    ui.add_space(6.0);
    let q = state.svc_search.trim().to_lowercase();
    let rows: Vec<_> = snap
        .services
        .iter()
        .filter(|s| {
            (!state.svc_running_only || s.running)
                && (q.is_empty()
                    || s.name.to_lowercase().contains(&q)
                    || s.display_name.to_lowercase().contains(&q)
                    || s.description.to_lowercase().contains(&q))
        })
        .collect();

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
                        hdr(ui, p, "Service Name", 175.0);
                        hdr(ui, p, "Display Name", 240.0);
                        hdr(ui, p, "Status", 95.0);
                        hdr(ui, p, "PID", 58.0);
                        hdr(ui, p, "Startup", 105.0);
                        hdr(ui, p, "Controls", 150.0);
                    });
                });

            egui::ScrollArea::both()
                .max_height(ui.available_height().max(220.0))
                .show_rows(ui, 25.0, rows.len(), |ui, range| {
                    for i in range {
                        let s = rows[i];
                        egui::Frame::none()
                            .fill(p.row_bg(false, false, i % 2 == 1))
                            .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    mono_cell(ui, &s.name, 175.0, p.text);
                                    ui.add_sized(
                                        [240.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&s.display_name)
                                                .size(11.0)
                                                .color(p.text_muted),
                                        )
                                        .truncate(),
                                    );
                                    ui.add_sized(
                                        [95.0, 19.0],
                                        egui::Label::new(
                                            egui::RichText::new(&s.status)
                                                .font(mono(10.0))
                                                .color(if s.running { p.green } else { p.text_dim }),
                                        )
                                        .truncate(),
                                    );
                                    mono_cell(
                                        ui,
                                        &s.pid.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
                                        58.0,
                                        p.text_muted,
                                    );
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
                            });
                    }
                });
        });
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

    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            section_heading(
                ui,
                p,
                "Startup Applications",
                Some(&format!("{} entries", snap.startup_apps.len())),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.startup_search)
                    .hint_text("Search name or command...")
                    .desired_width(240.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    hub.send(HubCommand::RefreshStartup);
                }
            });
        });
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
                ui.add(
                    egui::TextEdit::singleline(&mut state.apps_search)
                        .hint_text("Search application, publisher, version...")
                        .desired_width(250.0),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    if state.apps_tab_users {
                        hub.send(HubCommand::RefreshUsers);
                    } else {
                        hub.send(HubCommand::RefreshInstalledApps);
                    }
                }
            });
        });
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
        let rows: Vec<_> = snap
            .installed_apps
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.name.to_lowercase().contains(&q)
                    || a.publisher.to_lowercase().contains(&q)
                    || a.version.to_lowercase().contains(&q)
            })
            .collect();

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
                            hdr(ui, p, "Application / Package", 300.0);
                            hdr(ui, p, "Version", 130.0);
                            hdr(ui, p, "Publisher", 220.0);
                            hdr(ui, p, "Size", 86.0);
                            hdr(ui, p, "Installed", 86.0);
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
            section_heading(ui, p, "System & Hardware Properties", Some(&hw.hostname));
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
