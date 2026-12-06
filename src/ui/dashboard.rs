//! Unified Summary Dashboard (TMOG System Overview + Network Control Center).
use crate::core::firewall::EventSeverity;
use crate::core::rule_engine::format_countdown;
use crate::telemetry::{
    AppNetSummary, RemoteDestSummary, TelemetryHub, TelemetrySnapshot,
};
use crate::types::{GraphStyle, ProtocolType, RuleAction, TimeAxisMode};
use crate::ui::app::NavView;
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate, format_time_hms, format_uptime, graph_style_picker,
    kpi_card_log, oscilloscope_dual_log, section_heading, segmented_bar, time_axis_toggle,
};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::{
    is_blocked_by_rules, quick_block_row, CalmPolicy, RankSample, StableSlotOrder,
};
use eframe::egui;

#[derive(Default)]
pub struct DashboardState {
    last_snap_tick: Option<u64>,
    apps_hovered: bool,
    apps_dirty: bool,
    dests_hovered: bool,
    dests_dirty: bool,
    app_order: StableSlotOrder<AppNetSummary>,
    dest_order: StableSlotOrder<RemoteDestSummary>,
}

fn dashboard_policy(max_slots: usize) -> CalmPolicy {
    CalmPolicy {
        max_slots,
        reorder_interval_secs: 10.0,
        replace_interval_secs: 5.0,
        linger_secs: 8.0,
        hysteresis_ratio: 1.75,
        min_score_delta: 2048.0,
        ema_tau_secs: 4.5,
    }
}

pub struct DashboardOutcome {
    pub navigate_to: Option<NavView>,
    pub filter_connections_by: Option<String>,
    pub graph_style_changed: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut DashboardState,
    kill_existing: bool,
    anim_time: f64,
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

    let tick_changed = state.last_snap_tick != Some(snap.tick);
    if tick_changed || (state.apps_dirty && !state.apps_hovered) {
        let app_samples: Vec<RankSample<AppNetSummary>> = snap
            .app_summaries
            .iter()
            .cloned()
            .map(|a| RankSample {
                key: a.app_key.clone(),
                rate: a.tx_rate_bps + a.rx_rate_bps,
                bytes: a.bytes_sent.saturating_add(a.bytes_recv),
                conns: a.active_connections,
                data: a,
            })
            .collect();
        state.app_order.update(
            anim_time,
            dashboard_policy(8),
            app_samples,
            &[],
            state.apps_hovered,
            state.apps_hovered,
        );
        for entry in state.app_order.iter_entries_mut() {
            if entry.stale {
                entry.data.has_block_rule = is_blocked_by_rules(
                    &snap.rules,
                    &entry.data.name,
                    &entry.data.exe_path,
                    "0.0.0.0",
                    None,
                    0,
                    ProtocolType::Tcp,
                );
            }
        }
        state.apps_dirty = tick_changed && state.apps_hovered;
    }
    if tick_changed || (state.dests_dirty && !state.dests_hovered) {
        let dest_samples: Vec<RankSample<RemoteDestSummary>> = snap
            .dest_summaries
            .iter()
            .cloned()
            .map(|d| RankSample {
                key: d.remote_ip.clone(),
                rate: d.tx_rate_bps + d.rx_rate_bps,
                bytes: d.bytes_sent.saturating_add(d.bytes_recv),
                conns: d.active_connections,
                data: d,
            })
            .collect();
        state.dest_order.update(
            anim_time,
            dashboard_policy(7),
            dest_samples,
            &[],
            state.dests_hovered,
            state.dests_hovered,
        );
        for entry in state.dest_order.iter_entries_mut() {
            if entry.stale {
                let app_name = entry
                    .data
                    .apps
                    .first()
                    .map(String::as_str)
                    .unwrap_or("*");
                let app_path = if entry.data.top_app_path.is_empty() {
                    app_name
                } else {
                    entry.data.top_app_path.as_str()
                };
                let port = entry.data.ports.first().copied().unwrap_or(0);
                entry.data.is_blocked_any = is_blocked_by_rules(
                    &snap.rules,
                    app_name,
                    app_path,
                    &entry.data.remote_ip,
                    entry.data.domain.as_deref(),
                    port,
                    ProtocolType::Tcp,
                );
            }
        }
        state.dests_dirty = tick_changed && state.dests_hovered;
    }
    if tick_changed {
        state.last_snap_tick = Some(snap.tick);
    }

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
                                    "{} TCP · {} UDP · ↑{} ↓{} · {} listen",
                                    snap.active_tcp_count,
                                    snap.active_udp_count,
                                    snap.outbound_count,
                                    snap.inbound_count,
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
            let apps_card = p.card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    let sub = if state.apps_hovered {
                        "order paused on hover"
                    } else {
                        "by live traffic / sockets"
                    };
                    section_heading(ui, p, "Top Applications", Some(sub));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Graph >").clicked() {
                            out.navigate_to = Some(NavView::TrafficGraph);
                        }
                    });
                });
                ui.add_space(6.0);
                if state.app_order.is_empty() {
                    ui.label(
                        egui::RichText::new("No active network applications yet.")
                            .color(p.text_muted),
                    );
                } else {
                    let top_score = state
                        .app_order
                        .ordered_entries()
                        .map(|e| {
                            if e.ema_rate > 0.0 {
                                e.ema_rate
                            } else {
                                e.bytes as f64 + e.conns as f64 * 100.0
                            }
                        })
                        .fold(1.0f64, f64::max);

                    for entry in state.app_order.ordered_entries() {
                        let app = &entry.data;
                        let score = if entry.ema_rate > 0.0 {
                            entry.ema_rate
                        } else {
                            entry.bytes as f64 + entry.conns as f64 * 100.0
                        };
                        let frac = (score / top_score) as f32;
                        ui.push_id(&entry.key, |ui| {
                            ui.horizontal(|ui| {
                                let name_col = if app.has_block_rule {
                                    p.red
                                } else if entry.stale {
                                    p.text_muted
                                } else {
                                    p.text
                                };
                                let name_resp = ui.add_sized(
                                    [130.0, 20.0],
                                    egui::Button::new(
                                        egui::RichText::new(&app.name).size(11.5).color(name_col),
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

                                let left = if entry.stale {
                                    if entry.bytes > 0 {
                                        format_bytes(entry.bytes)
                                    } else {
                                        "idle".to_string()
                                    }
                                } else if app.tx_rate_bps + app.rx_rate_bps > 0.0 {
                                    format!(
                                        "↓{} ↑{}",
                                        format_rate(app.rx_rate_bps),
                                        format_rate(app.tx_rate_bps)
                                    )
                                } else if entry.bytes > 0 {
                                    format_bytes(entry.bytes)
                                } else {
                                    format!("{} IP(s)", app.unique_ips.len())
                                };
                                let right = if entry.stale {
                                    "idle".to_string()
                                } else {
                                    format!("{} conn", entry.conns)
                                };
                                let bar_col = if app.has_block_rule {
                                    p.red
                                } else {
                                    p.accent
                                };
                                segmented_bar(
                                    ui,
                                    p,
                                    18.0,
                                    frac.max(0.08),
                                    with_alpha(bar_col, if entry.stale { 75 } else { 140 }),
                                    &left,
                                    &right,
                                );
                            });
                        });
                    }
                }
            });
            state.apps_hovered = cols[0].rect_contains_pointer(apps_card.response.rect);

            let dests_card = p.card_frame().show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    let sub = if state.dests_hovered {
                        "order paused on hover"
                    } else {
                        "1-click block · hover to pause"
                    };
                    section_heading(ui, p, "Top Remote Destinations", Some(sub));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("All >").clicked() {
                            out.navigate_to = Some(NavView::Connections);
                        }
                    });
                });
                ui.add_space(6.0);
                if state.dest_order.is_empty() {
                    ui.label(
                        egui::RichText::new("No external connections observed.")
                            .color(p.text_muted),
                    );
                } else {
                    for entry in state.dest_order.ordered_entries() {
                        let d = &entry.data;
                        ui.push_id(&entry.key, |ui| {
                            let border_col = if entry.stale {
                                with_alpha(p.border, 150)
                            } else {
                                p.border
                            };
                            egui::Frame::none()
                                .fill(p.card_alt)
                                .stroke(egui::Stroke::new(1.0_f32, border_col))
                                .rounding(egui::Rounding::same(5.0))
                                .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let avail = ui.available_width();
                                        let btn_reserve = 166.0_f32.min(avail * 0.48);
                                        ui.allocate_ui_with_layout(
                                            egui::vec2((avail - btn_reserve).max(80.0), 0.0),
                                            egui::Layout::top_down(egui::Align::LEFT),
                                            |ui| {
                                                ui.set_max_width((avail - btn_reserve).max(80.0));
                                                let title_col = if d.is_blocked_any {
                                                    p.red
                                                } else if entry.stale {
                                                    p.text_muted
                                                } else {
                                                    p.text
                                                };
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&d.display_label)
                                                            .font(mono(11.0))
                                                            .strong()
                                                            .color(title_col),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&d.display_label);
                                                let app_lbl = d
                                                    .apps
                                                    .first()
                                                    .map(String::as_str)
                                                    .unwrap_or("—");
                                                let sub_line = if entry.stale {
                                                    format!(
                                                        "{} · {} · {} ({}) · idle",
                                                        d.remote_ip,
                                                        d.provider,
                                                        app_lbl,
                                                        format_bytes(entry.bytes)
                                                    )
                                                } else {
                                                    format!(
                                                        "{} · {} · {} ({})",
                                                        d.remote_ip,
                                                        d.provider,
                                                        app_lbl,
                                                        format_bytes(entry.bytes)
                                                    )
                                                };
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&sub_line)
                                                            .font(mono(9.5))
                                                            .color(if entry.stale {
                                                                p.text_dim
                                                            } else {
                                                                p.text_muted
                                                            }),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(sub_line);
                                            },
                                        );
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
                        });
                    }
                }
            });
            state.dests_hovered = cols[1].rect_contains_pointer(dests_card.response.rect);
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
