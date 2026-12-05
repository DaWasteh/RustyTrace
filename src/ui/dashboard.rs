//! Unified Summary Dashboard (TMOG System Overview + Network Control Center).
use crate::core::firewall::EventSeverity;
use crate::core::rule_engine::format_countdown;
use crate::telemetry::{TelemetryHub, TelemetrySnapshot};
use crate::types::{GraphStyle, RuleAction, TimeAxisMode};
use crate::ui::app::NavView;
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate, format_time_hms, format_uptime, graph_style_picker,
    kpi_card_log, oscilloscope_dual_log, section_heading, segmented_bar, time_axis_toggle,
};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::quick_block_row;
use eframe::egui;

pub struct DashboardOutcome {
    pub navigate_to: Option<NavView>,
    pub filter_connections_by: Option<String>,
    pub graph_style_changed: bool,
}

pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    kill_existing: bool,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> DashboardOutcome {
    let mut out = DashboardOutcome {
        navigate_to: None,
        filter_connections_by: None,
        graph_style_changed: false,
    };
    let active_style = *graph_style;
    let active_axis = *time_axis;

    egui::ScrollArea::vertical().show(ui, |ui| {
        // ── Row 1: 6 Precision KPI Hero Cards ───────────────────────────────
        let avail_w = ui.available_width();
        let cols = if avail_w >= 1120.0 {
            6
        } else if avail_w >= 760.0 {
            3
        } else {
            2
        };
        let gap = 8.0;
        let card_w = ((avail_w - gap * (cols - 1) as f32) / cols as f32).max(150.0);
        let card_h = 84.0;

        let active_blocks = snap
            .rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action == RuleAction::Block)
            .count();
        let next_temp = snap
            .rules
            .iter()
            .filter(|r| r.enabled && r.temporary)
            .filter_map(|r| r.remaining_seconds())
            .min();

        let top_gpu = snap.gpus.first();
        let gpu_val = top_gpu
            .and_then(|g| g.utilization_pct)
            .map(|v| format!("{v:.0}%"))
            .unwrap_or_else(|| {
                if let Some(g) = top_gpu {
                    if g.vram_total_bytes > 0 {
                        format!(
                            "{:.0}% V",
                            g.vram_used_bytes as f64 / g.vram_total_bytes as f64 * 100.0
                        )
                    } else {
                        "N/A".to_string()
                    }
                } else {
                    "N/A".to_string()
                }
            });
        let gpu_sub = if snap.gpus.len() > 1 {
            format!("{} GPUs detected", snap.gpus.len())
        } else if let Some(g) = top_gpu {
            g.name.chars().take(20).collect()
        } else {
            "No hardware GPU".to_string()
        };

        let cards_per_row = cols;
        let draw_row = |ui: &mut egui::Ui, range: std::ops::Range<usize>, out: &mut DashboardOutcome| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for i in range {
                    match i {
                        0 => {
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "CPU Usage",
                                &format!("{:.1}%", snap.cpu_global_pct),
                                &format!(
                                    "{}T · {:.2} GHz",
                                    snap.hardware.cpu_logical_cores,
                                    snap.cpu_freq_mhz as f32 / 1000.0
                                ),
                                p.heat_color(snap.cpu_global_pct),
                                Some(&snap.cpu_log),
                                Some(100.0),
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::Performance);
                            }
                        }
                        1 => {
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "Memory",
                                &format!("{:.1}%", snap.ram_pct),
                                &format!(
                                    "{} / {}",
                                    format_bytes(snap.ram_used_bytes),
                                    format_bytes(snap.ram_total_bytes)
                                ),
                                p.purple,
                                Some(&snap.ram_log),
                                Some(100.0),
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::Performance);
                            }
                        }
                        2 => {
                            let g_hist = snap.gpu_util_log.first();
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "GPU",
                                &gpu_val,
                                &gpu_sub,
                                p.cyan,
                                g_hist,
                                Some(100.0),
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::Performance);
                            }
                        }
                        3 => {
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "Net Traffic (RX)",
                                &format_rate(snap.net_total_rx_bps),
                                &format!("TX {}", format_rate(snap.net_total_tx_bps)),
                                p.green,
                                Some(&snap.net_rx_log),
                                None,
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::TrafficGraph);
                            }
                        }
                        4 => {
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "Connections",
                                &format!("{}", snap.active_tcp_count + snap.active_udp_count),
                                &format!(
                                    "{} TCP · {} UDP · {} lst",
                                    snap.active_tcp_count,
                                    snap.active_udp_count,
                                    snap.listening_count
                                ),
                                p.accent,
                                None,
                                None,
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::Connections);
                            }
                        }
                        _ => {
                            let sub = if let Some(rem) = next_temp {
                                format!("next temp: {}", format_countdown(rem))
                            } else if snap.firewall_summary.available {
                                format!("{} kernel filters", snap.firewall_summary.active_kernel_filters)
                            } else {
                                "elevate to enforce".to_string()
                            };
                            let r = kpi_card_log(
                                ui,
                                p,
                                card_w,
                                card_h,
                                "Block Rules",
                                &format!("{active_blocks}"),
                                &sub,
                                if active_blocks > 0 { p.red } else { p.amber },
                                None,
                                None,
                                active_style,
                                active_axis,
                            );
                            if r.clicked() {
                                out.navigate_to = Some(NavView::Rules);
                            }
                        }
                    }
                }
            });
        };

        let mut start = 0;
        while start < 6 {
            let end = (start + cards_per_row).min(6);
            draw_row(ui, start..end, &mut out);
            ui.add_space(8.0);
            start = end;
        }

        // ── Row 2: Live Dual Oscilloscopes (Network Tx/Rx + CPU/RAM) ────────
        ui.columns(2, |cols| {
            p.card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    section_heading(
                        ui,
                        p,
                        "Network Throughput",
                        Some(&format!(
                            "Session RX {}  ·  TX {}",
                            format_bytes(snap.net_session_rx_bytes),
                            format_bytes(snap.net_session_tx_bytes)
                        )),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if graph_style_picker(
                            ui,
                            "dashboard_graph_style_cb",
                            graph_style,
                            GraphStyle::TmogOscilloscope,
                            92.0,
                        ) {
                            out.graph_style_changed = true;
                        }
                        if time_axis_toggle(ui, time_axis) {
                            out.graph_style_changed = true;
                        }
                    });
                });
                ui.add_space(6.0);
                oscilloscope_dual_log(
                    ui,
                    p,
                    168.0,
                    "↓ RX",
                    &snap.net_rx_log,
                    p.green,
                    "↑ TX",
                    &snap.net_tx_log,
                    p.cyan,
                    None,
                    |v| format_rate(v as f64),
                    *graph_style,
                    *time_axis,
                );
            });

            p.card_frame().show(&mut cols[1], |ui| {
                section_heading(
                    ui,
                    p,
                    "System CPU & RAM",
                    Some(&format!(
                        "Uptime {}  ·  {} procs  ·  {} frames",
                        format_uptime(snap.uptime_secs),
                        snap.processes.len(),
                        snap.flight_frames.len()
                    )),
                );
                ui.add_space(6.0);
                oscilloscope_dual_log(
                    ui,
                    p,
                    168.0,
                    "CPU",
                    &snap.cpu_log,
                    p.accent,
                    "RAM",
                    &snap.ram_log,
                    p.purple,
                    Some(100.0),
                    |v| format!("{v:.1}%"),
                    *graph_style,
                    *time_axis,
                );
            });
        });

        ui.add_space(10.0);

        // ── Row 3: Top Talkers (Apps) + Top Remote Destinations w/ 1-Click Block
        ui.columns(2, |cols| {
            p.card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    section_heading(ui, p, "Top Applications", Some("by live traffic / sockets"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Graph >").clicked() {
                            out.navigate_to = Some(NavView::TrafficGraph);
                        }
                    });
                });
                ui.add_space(6.0);
                if snap.app_summaries.is_empty() {
                    ui.label(egui::RichText::new("No active network applications yet.").color(p.text_muted));
                } else {
                    let top_score = snap
                        .app_summaries
                        .iter()
                        .map(|a| {
                            let r = a.tx_rate_bps + a.rx_rate_bps;
                            if r > 0.0 {
                                r
                            } else {
                                (a.bytes_sent + a.bytes_recv) as f64 + a.active_connections as f64 * 100.0
                            }
                        })
                        .fold(1.0f64, f64::max);

                    for app in snap.app_summaries.iter().take(8) {
                        let score = {
                            let r = app.tx_rate_bps + app.rx_rate_bps;
                            if r > 0.0 {
                                r
                            } else {
                                (app.bytes_sent + app.bytes_recv) as f64
                                    + app.active_connections as f64 * 100.0
                            }
                        };
                        let frac = (score / top_score) as f32;
                        ui.horizontal(|ui| {
                            let name_resp = ui.add_sized(
                                [130.0, 20.0],
                                egui::Button::new(
                                    egui::RichText::new(&app.name)
                                        .size(11.5)
                                        .color(if app.has_block_rule { p.red } else { p.text }),
                                )
                                .frame(false),
                            );
                            if name_resp
                                .on_hover_text(format!(
                                    "{}\nClick to filter Connections by {}",
                                    app.exe_path, app.name
                                ))
                                .clicked()
                            {
                                out.filter_connections_by = Some(app.name.clone());
                                out.navigate_to = Some(NavView::Connections);
                            }

                            let left = if app.tx_rate_bps + app.rx_rate_bps > 0.0 {
                                format!(
                                    "↓{} ↑{}",
                                    format_rate(app.rx_rate_bps),
                                    format_rate(app.tx_rate_bps)
                                )
                            } else if app.bytes_sent + app.bytes_recv > 0 {
                                format_bytes(app.bytes_sent + app.bytes_recv)
                            } else {
                                format!("{} IP(s)", app.unique_ips.len())
                            };
                            let right = format!("{} conn", app.active_connections);
                            segmented_bar(
                                ui,
                                p,
                                18.0,
                                frac.max(0.08),
                                with_alpha(if app.has_block_rule { p.red } else { p.accent }, 140),
                                &left,
                                &right,
                            );
                        });
                    }
                }
            });

            p.card_frame().show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    section_heading(
                        ui,
                        p,
                        "Top Remote Destinations",
                        Some("1-click block per app + IP"),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("All >").clicked() {
                            out.navigate_to = Some(NavView::Connections);
                        }
                    });
                });
                ui.add_space(6.0);
                if snap.dest_summaries.is_empty() {
                    ui.label(egui::RichText::new("No external connections observed.").color(p.text_muted));
                } else {
                    for d in snap.dest_summaries.iter().take(7) {
                        egui::Frame::none()
                            .fill(p.card_alt)
                            .stroke(egui::Stroke::new(1.0_f32, p.border))
                            .rounding(egui::Rounding::same(5.0))
                            .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        let lbl: String =
                                            d.display_label.chars().take(32).collect();
                                        ui.label(
                                            egui::RichText::new(lbl)
                                                .font(mono(11.0))
                                                .strong()
                                                .color(if d.is_blocked_any { p.red } else { p.text }),
                                        );
                                        let app_lbl = d.apps.first().map(String::as_str).unwrap_or("—");
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} · {} · {} ({})",
                                                d.remote_ip,
                                                d.provider,
                                                app_lbl,
                                                format_bytes(d.bytes_sent + d.bytes_recv)
                                            ))
                                            .font(mono(9.5))
                                            .color(p.text_muted),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let app_name = d
                                                .apps
                                                .first()
                                                .map(String::as_str)
                                                .unwrap_or("*");
                                            let app_path = if d.top_app_path.is_empty() {
                                                app_name
                                            } else {
                                                d.top_app_path.as_str()
                                            };
                                            quick_block_row(
                                                ui,
                                                p,
                                                hub,
                                                app_path,
                                                app_name,
                                                Some(&d.remote_ip),
                                                kill_existing,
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

        ui.add_space(10.0);

        // ── Row 4: Disk I/O + Multi-GPU Summary + Firewall Event Feed ───────
        ui.columns(2, |cols| {
            p.card_frame().show(&mut cols[0], |ui| {
                section_heading(ui, p, "Hardware Summary", Some(&snap.hardware.cpu_brand));
                ui.add_space(6.0);
                // Multi-GPU compact list
                for g in &snap.gpus {
                    let vram_frac = if g.vram_total_bytes > 0 {
                        g.vram_used_bytes as f32 / g.vram_total_bytes as f32
                    } else {
                        0.0
                    };
                    let u_str = g
                        .utilization_pct
                        .map(|u| format!("{u:.0}% util"))
                        .unwrap_or_else(|| "util N/A".to_string());
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [180.0, 18.0],
                            egui::Label::new(
                                egui::RichText::new(format!("GPU {}: {}", g.index, g.name)).size(11.0),
                            )
                            .truncate(),
                        );
                        segmented_bar(
                            ui,
                            p,
                            16.0,
                            vram_frac,
                            with_alpha(p.cyan, 155),
                            &u_str,
                            &format!(
                                "{} / {}",
                                format_bytes(g.vram_used_bytes),
                                format_bytes(g.vram_total_bytes)
                            ),
                        );
                    });
                }
                ui.add_space(6.0);
                // Disks compact bars
                for d in snap.disks.iter().take(4) {
                    let frac = if d.total_bytes > 0 {
                        d.used_bytes as f32 / d.total_bytes as f32
                    } else {
                        0.0
                    };
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [180.0, 18.0],
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "{} ({}, {})",
                                    d.mount_point, d.kind, d.file_system
                                ))
                                .size(11.0),
                            )
                            .truncate(),
                        );
                        segmented_bar(
                            ui,
                            p,
                            16.0,
                            frac,
                            with_alpha(if frac > 0.9 { p.red } else { p.purple }, 150),
                            &format!("{:.0}% used", frac * 100.0),
                            &format!("{} free", format_bytes(d.available_bytes)),
                        );
                    });
                }
            });

            p.card_frame().show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    section_heading(
                        ui,
                        p,
                        "Firewall & Rule Activity",
                        Some(&snap.firewall_summary.backend_name),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Rules >").clicked() {
                            out.navigate_to = Some(NavView::Rules);
                        }
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("dash_fw_events")
                    .max_height(132.0)
                    .show(ui, |ui| {
                        if snap.firewall_events.is_empty() {
                            ui.label(egui::RichText::new("No firewall events yet.").color(p.text_muted));
                        } else {
                            for ev in snap.firewall_events.iter().take(20) {
                                let col = match ev.severity {
                                    EventSeverity::Success => p.green,
                                    EventSeverity::Warning => p.amber,
                                    EventSeverity::Error => p.red,
                                    EventSeverity::Info => p.accent,
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(format_time_hms(ev.timestamp_ms))
                                            .font(mono(9.5))
                                            .color(p.text_dim),
                                    );
                                    badge_pill(
                                        ui,
                                        match ev.severity {
                                            EventSeverity::Success => "OK",
                                            EventSeverity::Warning => "WARN",
                                            EventSeverity::Error => "ERR",
                                            EventSeverity::Info => "INFO",
                                        },
                                        col,
                                    );
                                    ui.label(egui::RichText::new(&ev.message).size(11.0));
                                });
                            }
                        }
                    });
            });
        });
    });

    out
}
