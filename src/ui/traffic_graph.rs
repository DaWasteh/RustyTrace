//! Interactive App <-> Destination Network Traffic Graph + Bandwidth Timeline!
//!
//! Features:
//! - Columns (bipartite App -> Destination) & Radial topology layouts
//! - Group destinations by `IP / Domain` OR `Provider / ASN`
//! - Pan, mouse-wheel zoom, drag individual nodes
//! - Smooth 60Hz animated directional pulse dots along active edges
//! - Dashed red edges for blocked rules, amber glow for temporary blocks
//! - Click any App, Destination, or Edge -> live side Inspector with 1-click Perm / Temp Block!
use crate::core::rule_engine::AccessRule;
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::{GraphStyle, RuleAction, RuleDirection, TimeAxisMode};
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate, graph_style_picker, oscilloscope_multi_log,
    time_axis_toggle,
};
use crate::ui::theme::{mono, prop, with_alpha, ThemePalette};
use eframe::egui::{self, Align2, Color32, Pos2, Rounding, Sense, Stroke, Vec2};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphSubTab {
    Topology,
    Timeline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphGrouping {
    ByIpDomain,
    ByProvider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphLayoutMode {
    Bipartite,
    Radial,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphSelection {
    App(String),
    Dest(String),
    Edge { app: String, dest: String },
}

pub struct TrafficGraphState {
    pub sub_tab: GraphSubTab,
    pub grouping: GraphGrouping,
    pub layout: GraphLayoutMode,
    pub external_only: bool,
    pub active_only: bool,
    pub include_time_wait: bool,
    pub blocked_only: bool,
    pub max_apps: usize,
    pub max_dests: usize,
    pub search: String,
    pub zoom: f32,
    pub pan: Vec2,
    pub node_offsets: HashMap<String, Vec2>,
    pub dragging_node: Option<String>,
    pub selection: Option<GraphSelection>,
}

impl Default for TrafficGraphState {
    fn default() -> Self {
        Self {
            sub_tab: GraphSubTab::Topology,
            grouping: GraphGrouping::ByIpDomain,
            layout: GraphLayoutMode::Bipartite,
            external_only: false,
            active_only: true,
            include_time_wait: false,
            blocked_only: false,
            max_apps: 14,
            max_dests: 20,
            search: String::new(),
            zoom: 1.0,
            pan: Vec2::ZERO,
            node_offsets: HashMap::new(),
            dragging_node: None,
            selection: None,
        }
    }
}

struct AppNode {
    key: String,
    name: String,
    exe_path: String,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    pos: Pos2,
    radius: f32,
}

struct DestNode {
    key: String,
    label: String,
    sub: String,
    sample_ip: String,
    provider: String,
    is_local: bool,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    pos: Pos2,
    radius: f32,
}

struct GraphEdge {
    app_idx: usize,
    dest_idx: usize,
    rate: f64,
    bytes: u64,
    conns: usize,
    blocked: bool,
    sample_ip: String,
    ports: Vec<u16>,
    rtt: Option<f32>,
}

/// Request raised when user clicks "Custom Rule..." from the graph inspector.
pub struct OpenRuleRequest {
    pub process_path: String,
    pub process_name: String,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut TrafficGraphState,
    kill_existing: bool,
    anim_time: f64,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> (Option<OpenRuleRequest>, bool) {
    let mut open_rule_req = None;
    let mut style_changed = false;

    // Toolbar
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut state.sub_tab, GraphSubTab::Topology, "Interactive Map");
            ui.selectable_value(&mut state.sub_tab, GraphSubTab::Timeline, "Bandwidth Charts");
            ui.separator();

            if state.sub_tab == GraphSubTab::Topology {
                ui.label(egui::RichText::new("Group:").color(p.text_muted).size(11.5));
                ui.selectable_value(&mut state.grouping, GraphGrouping::ByIpDomain, "IP / Domain");
                ui.selectable_value(&mut state.grouping, GraphGrouping::ByProvider, "Provider");
                ui.separator();

                ui.selectable_value(&mut state.layout, GraphLayoutMode::Bipartite, "Columns");
                ui.selectable_value(&mut state.layout, GraphLayoutMode::Radial, "Radial");
                ui.separator();

                ui.checkbox(&mut state.active_only, "Active");
                ui.checkbox(&mut state.include_time_wait, "TIME_WAIT");
                ui.checkbox(&mut state.external_only, "External only");
                ui.checkbox(&mut state.blocked_only, "Blocked");
                ui.separator();

                ui.add(
                    egui::TextEdit::singleline(&mut state.search)
                        .hint_text("Filter app / IP / domain...")
                        .desired_width(155.0),
                );
                if ui.button("Reset View").clicked() {
                    state.zoom = 1.0;
                    state.pan = Vec2::ZERO;
                    state.node_offsets.clear();
                }
            }
        });
    });

    ui.add_space(6.0);

    match state.sub_tab {
        GraphSubTab::Topology => {
            open_rule_req = render_topology(ui, p, snap, hub, state, kill_existing, anim_time);
        }
        GraphSubTab::Timeline => {
            style_changed = render_bandwidth_charts(ui, p, snap, graph_style, time_axis);
        }
    }

    (open_rule_req, style_changed)
}

fn render_topology(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut TrafficGraphState,
    kill_existing: bool,
    anim_time: f64,
) -> Option<OpenRuleRequest> {
    let q = state.search.trim().to_lowercase();

    // Aggregate filtered connections into app -> dest edges
    #[derive(Default)]
    struct EdgeAcc {
        rate: f64,
        bytes: u64,
        conns: usize,
        blocked: bool,
        sample_ip: String,
        ports: Vec<u16>,
        rtt_sum: f32,
        rtt_cnt: u32,
    }
    struct AppAcc {
        name: String,
        exe_path: String,
        rate: f64,
        bytes: u64,
        conns: usize,
        blocked: bool,
    }
    struct DestAcc {
        label: String,
        sub: String,
        sample_ip: String,
        provider: String,
        is_local: bool,
        rate: f64,
        bytes: u64,
        conns: usize,
        blocked: bool,
    }

    let mut apps_acc: HashMap<String, AppAcc> = HashMap::new();
    let mut dests_acc: HashMap<String, DestAcc> = HashMap::new();
    let mut edges_acc: HashMap<(String, String), EdgeAcc> = HashMap::new();

    for c in &snap.connections {
        if c.state.is_listening() || c.remote_port == 0 {
            continue;
        }
        if state.active_only && !c.active {
            continue;
        }
        if !state.include_time_wait && c.state == crate::platform::SocketState::TimeWait {
            continue;
        }
        if state.external_only && c.is_local {
            continue;
        }
        let is_blocked = c.matched_rule_action == Some(RuleAction::Block);
        if state.blocked_only && !is_blocked {
            continue;
        }
        if !q.is_empty() {
            let hit = c.process_name.to_lowercase().contains(&q)
                || c.remote_ip.to_lowercase().contains(&q)
                || c.provider.to_lowercase().contains(&q)
                || c.remote_domain
                    .as_deref()
                    .map(|d| d.to_lowercase().contains(&q))
                    .unwrap_or(false);
            if !hit {
                continue;
            }
        }

        let app_key = c.process_name.to_lowercase();
        let (dest_key, d_label, d_sub) = match state.grouping {
            GraphGrouping::ByIpDomain => {
                let lbl = c
                    .remote_domain
                    .clone()
                    .unwrap_or_else(|| c.remote_ip.clone());
                let sub = if c.remote_domain.is_some() {
                    format!("{}  ·  {}", c.remote_ip, c.provider)
                } else {
                    c.provider.clone()
                };
                (c.remote_ip.clone(), lbl, sub)
            }
            GraphGrouping::ByProvider => {
                let prov = c.provider.clone();
                (
                    format!("prov:{prov}"),
                    prov,
                    if c.is_local {
                        "Local Network".to_string()
                    } else {
                        "External ASN / Range".to_string()
                    },
                )
            }
        };

        let rate = c.tx_rate_bps + c.rx_rate_bps;
        let bytes = c.bytes_sent + c.bytes_recv;

        let ae = apps_acc.entry(app_key.clone()).or_insert_with(|| AppAcc {
            name: c.process_name.clone(),
            exe_path: c.process_path.clone(),
            rate: 0.0,
            bytes: 0,
            conns: 0,
            blocked: false,
        });
        if ae.exe_path.is_empty() && !c.process_path.is_empty() {
            ae.exe_path = c.process_path.clone();
        }
        ae.rate += rate;
        ae.bytes += bytes;
        ae.conns += 1;
        ae.blocked |= is_blocked;

        let de = dests_acc.entry(dest_key.clone()).or_insert_with(|| DestAcc {
            label: d_label,
            sub: d_sub,
            sample_ip: c.remote_ip.clone(),
            provider: c.provider.clone(),
            is_local: c.is_local,
            rate: 0.0,
            bytes: 0,
            conns: 0,
            blocked: false,
        });
        de.rate += rate;
        de.bytes += bytes;
        de.conns += 1;
        de.blocked |= is_blocked;

        let ee = edges_acc.entry((app_key, dest_key)).or_default();
        ee.rate += rate;
        ee.bytes += bytes;
        ee.conns += 1;
        ee.blocked |= is_blocked;
        if ee.sample_ip.is_empty() {
            ee.sample_ip = c.remote_ip.clone();
        }
        if !ee.ports.contains(&c.remote_port) && ee.ports.len() < 8 {
            ee.ports.push(c.remote_port);
        }
        if let Some(r) = c.rtt_ms {
            ee.rtt_sum += r;
            ee.rtt_cnt += 1;
        }
    }

    // Sort & trim to keep canvas legible
    let mut app_list: Vec<(String, AppAcc)> = apps_acc.into_iter().collect();
    app_list.sort_by(|a, b| {
        b.1.rate
            .partial_cmp(&a.1.rate)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.bytes.cmp(&a.1.bytes))
            .then_with(|| b.1.conns.cmp(&a.1.conns))
    });
    app_list.truncate(state.max_apps);

    let mut dest_list: Vec<(String, DestAcc)> = dests_acc.into_iter().collect();
    dest_list.sort_by(|a, b| {
        b.1.rate
            .partial_cmp(&a.1.rate)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.bytes.cmp(&a.1.bytes))
            .then_with(|| b.1.conns.cmp(&a.1.conns))
    });
    dest_list.truncate(state.max_dests);

    let inspector_w = if state.selection.is_some() { 300.0 } else { 0.0 };
    let avail = ui.available_size();
    let canvas_w = (avail.x - inspector_w - if inspector_w > 0.0 { 10.0 } else { 0.0 }).max(260.0);
    let canvas_h = avail.y.max(360.0);

    let mut open_rule_req = None;

    ui.horizontal_top(|ui| {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(canvas_w, canvas_h), Sense::click_and_drag());
        let painter = ui.painter_at(rect);

        // Background + subtle dot matrix grid
        painter.rect_filled(rect, Rounding::same(8.0), p.chart_bg);
        let spacing = 28.0 * state.zoom.clamp(0.5, 2.0);
        let mut gx = rect.min.x + (state.pan.x % spacing);
        while gx < rect.max.x {
            let mut gy = rect.min.y + (state.pan.y % spacing);
            while gy < rect.max.y {
                if gx >= rect.min.x && gy >= rect.min.y {
                    painter.circle_filled(Pos2::new(gx, gy), 0.9, with_alpha(p.grid, 180));
                }
                gy += spacing;
            }
            gx += spacing;
        }
        painter.rect_stroke(rect, Rounding::same(8.0), Stroke::new(1.0_f32, p.border));

        // Zoom via mouse wheel over canvas
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                let factor = (1.0 + scroll * 0.0015).clamp(0.85, 1.18);
                state.zoom = (state.zoom * factor).clamp(0.45, 2.5);
            }
        }

        // Compute base node coordinates
        let center = rect.center() + state.pan;
        let max_app_weight = app_list
            .iter()
            .map(|(_, a)| a.rate.max(a.bytes as f64 * 0.01).max(a.conns as f64))
            .fold(1.0f64, f64::max);
        let max_dest_weight = dest_list
            .iter()
            .map(|(_, d)| d.rate.max(d.bytes as f64 * 0.01).max(d.conns as f64))
            .fold(1.0f64, f64::max);

        let mut app_nodes: Vec<AppNode> = Vec::with_capacity(app_list.len());
        let mut app_idx_map: HashMap<String, usize> = HashMap::new();
        for (i, (k, a)) in app_list.into_iter().enumerate() {
            let base = match state.layout {
                GraphLayoutMode::Bipartite => {
                    let count = (app_idx_map.len().max(1)) as f32;
                    let _ = count;
                    Pos2::ZERO // filled right below with total count
                }
                GraphLayoutMode::Radial => Pos2::ZERO,
            };
            let w = a.rate.max(a.bytes as f64 * 0.01).max(a.conns as f64);
            let r = (10.0 + ((w / max_app_weight).sqrt() as f32) * 11.0) * state.zoom.clamp(0.7, 1.4);
            app_idx_map.insert(k.clone(), i);
            app_nodes.push(AppNode {
                key: k,
                name: a.name,
                exe_path: a.exe_path,
                rate: a.rate,
                bytes: a.bytes,
                conns: a.conns,
                blocked: a.blocked,
                pos: base,
                radius: r,
            });
        }
        let na = app_nodes.len().max(1);
        for (i, n) in app_nodes.iter_mut().enumerate() {
            let base = match state.layout {
                GraphLayoutMode::Bipartite => {
                    let span_y = (canvas_h - 90.0) * state.zoom;
                    let step = span_y / na.max(1) as f32;
                    let y = center.y - span_y * 0.5 + step * (i as f32 + 0.5);
                    let x = center.x - canvas_w * 0.27 * state.zoom;
                    Pos2::new(x, y)
                }
                GraphLayoutMode::Radial => {
                    let rad = (canvas_w.min(canvas_h) * 0.16 * state.zoom).max(55.0);
                    let ang = (i as f32 / na as f32) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                    Pos2::new(center.x + ang.cos() * rad, center.y + ang.sin() * rad)
                }
            };
            let off = state.node_offsets.get(&format!("a:{}", n.key)).copied().unwrap_or(Vec2::ZERO);
            n.pos = base + off * state.zoom;
        }

        let mut dest_nodes: Vec<DestNode> = Vec::with_capacity(dest_list.len());
        let mut dest_idx_map: HashMap<String, usize> = HashMap::new();
        for (i, (k, d)) in dest_list.into_iter().enumerate() {
            let w = d.rate.max(d.bytes as f64 * 0.01).max(d.conns as f64);
            let r = (8.0 + ((w / max_dest_weight).sqrt() as f32) * 10.0) * state.zoom.clamp(0.7, 1.4);
            dest_idx_map.insert(k.clone(), i);
            dest_nodes.push(DestNode {
                key: k,
                label: d.label,
                sub: d.sub,
                sample_ip: d.sample_ip,
                provider: d.provider,
                is_local: d.is_local,
                rate: d.rate,
                bytes: d.bytes,
                conns: d.conns,
                blocked: d.blocked,
                pos: Pos2::ZERO,
                radius: r,
            });
        }
        let nd = dest_nodes.len().max(1);
        for (i, n) in dest_nodes.iter_mut().enumerate() {
            let base = match state.layout {
                GraphLayoutMode::Bipartite => {
                    let span_y = (canvas_h - 80.0) * state.zoom;
                    let step = span_y / nd.max(1) as f32;
                    let y = center.y - span_y * 0.5 + step * (i as f32 + 0.5);
                    let x = center.x + canvas_w * 0.24 * state.zoom;
                    Pos2::new(x, y)
                }
                GraphLayoutMode::Radial => {
                    let rad = (canvas_w.min(canvas_h) * 0.39 * state.zoom).max(145.0);
                    let ang = (i as f32 / nd as f32) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
                    Pos2::new(center.x + ang.cos() * rad, center.y + ang.sin() * rad)
                }
            };
            let off = state.node_offsets.get(&format!("d:{}", n.key)).copied().unwrap_or(Vec2::ZERO);
            n.pos = base + off * state.zoom;
        }

        let mut edges: Vec<GraphEdge> = Vec::new();
        for ((ak, dk), ea) in edges_acc {
            if let (Some(&ai), Some(&di)) = (app_idx_map.get(&ak), dest_idx_map.get(&dk)) {
                edges.push(GraphEdge {
                    app_idx: ai,
                    dest_idx: di,
                    rate: ea.rate,
                    bytes: ea.bytes,
                    conns: ea.conns,
                    blocked: ea.blocked,
                    sample_ip: ea.sample_ip,
                    ports: ea.ports,
                    rtt: (ea.rtt_cnt > 0).then(|| ea.rtt_sum / ea.rtt_cnt as f32),
                });
            }
        }

        // Handle node drag / click / canvas pan
        if resp.drag_started() {
            if let Some(pos) = resp.interact_pointer_pos() {
                state.dragging_node = hit_test_node(pos, &app_nodes, &dest_nodes);
            }
        }
        if resp.dragged() {
            let delta = resp.drag_delta();
            if let Some(ref drag_id) = state.dragging_node {
                let entry = state.node_offsets.entry(drag_id.clone()).or_insert(Vec2::ZERO);
                *entry += delta / state.zoom.max(0.2);
            } else {
                state.pan += delta;
            }
        }
        if resp.drag_stopped() {
            state.dragging_node = None;
        }
        if resp.clicked() {
            if let Some(pos) = resp.interact_pointer_pos() {
                if let Some(hit) = hit_test_node(pos, &app_nodes, &dest_nodes) {
                    if let Some(ak) = hit.strip_prefix("a:") {
                        state.selection = Some(GraphSelection::App(ak.to_string()));
                    } else if let Some(dk) = hit.strip_prefix("d:") {
                        state.selection = Some(GraphSelection::Dest(dk.to_string()));
                    }
                } else if let Some(e) = hit_test_edge(pos, &edges, &app_nodes, &dest_nodes) {
                    state.selection = Some(GraphSelection::Edge {
                        app: app_nodes[e.app_idx].key.clone(),
                        dest: dest_nodes[e.dest_idx].key.clone(),
                    });
                } else {
                    state.selection = None;
                }
            }
        }

        if app_nodes.is_empty() {
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "No connections match current graph filter.\nUncheck 'Blocked' or 'External only' to view all flows.",
                prop(13.0),
                p.text_muted,
            );
        } else {
            // Draw column headers in bipartite mode
            if state.layout == GraphLayoutMode::Bipartite {
                let ax = center.x - canvas_w * 0.27 * state.zoom;
                let dx = center.x + canvas_w * 0.24 * state.zoom;
                painter.text(
                    Pos2::new(ax, rect.min.y + 14.0),
                    Align2::CENTER_TOP,
                    format!("APPLICATIONS ({})", app_nodes.len()),
                    mono(10.0),
                    p.text_dim,
                );
                painter.text(
                    Pos2::new(dx, rect.min.y + 14.0),
                    Align2::CENTER_TOP,
                    format!("DESTINATIONS ({})", dest_nodes.len()),
                    mono(10.0),
                    p.text_dim,
                );
            }

            let max_edge_rate = edges
                .iter()
                .map(|e| e.rate.max(e.bytes as f64 * 0.01))
                .fold(1.0f64, f64::max);

            // Draw smooth cubic Bezier edges + animated flow pulses
            for (ei, e) in edges.iter().enumerate() {
                let a = &app_nodes[e.app_idx];
                let d = &dest_nodes[e.dest_idx];

                let highlighted = match &state.selection {
                    None => true,
                    Some(GraphSelection::App(ak)) => &a.key == ak,
                    Some(GraphSelection::Dest(dk)) => &d.key == dk,
                    Some(GraphSelection::Edge { app, dest }) => &a.key == app && &d.key == dest,
                };

                let base_col = if e.blocked {
                    p.red
                } else if e.rate > 10_240.0 {
                    p.green
                } else if d.is_local {
                    p.cyan
                } else {
                    p.accent
                };
                let alpha = if highlighted {
                    if state.selection.is_some() { 225 } else { 125 }
                } else {
                    22
                };
                let thickness = if state.selection.is_some() && highlighted {
                    (1.8 + ((e.rate / max_edge_rate).sqrt() as f32) * 3.2).clamp(1.6, 5.2)
                } else {
                    (1.1 + ((e.rate / max_edge_rate).sqrt() as f32) * 2.8).clamp(1.0, 4.2)
                };

                let (c1, c2) = bezier_controls(a.pos, d.pos, state.layout, center);
                let steps = 18;
                let mut pts = Vec::with_capacity(steps + 1);
                for s in 0..=steps {
                    let t = s as f32 / steps as f32;
                    pts.push(eval_cubic(a.pos, c1, c2, d.pos, t));
                }

                if e.blocked {
                    // Dashed red curve for blocked flows
                    for chunk in pts.chunks(2) {
                        if chunk.len() == 2 {
                            painter.line_segment(
                                [chunk[0], chunk[1]],
                                Stroke::new(thickness.max(1.5), with_alpha(base_col, alpha)),
                            );
                        }
                    }
                } else {
                    painter.add(egui::Shape::line(
                        pts,
                        Stroke::new(thickness, with_alpha(base_col, alpha)),
                    ));
                    // 60Hz animated packet pulse dot
                    if highlighted {
                        let speed = if e.rate > 100_000.0 {
                            0.65
                        } else if e.rate > 1_024.0 {
                            0.38
                        } else {
                            0.18
                        };
                        let phase = ((anim_time * speed) + (ei as f64 * 0.17)) % 1.0;
                        let pt = eval_cubic(a.pos, c1, c2, d.pos, phase as f32);
                        let dot_r = if e.rate > 10_000.0 { 3.2 } else { 2.1 };
                        painter.circle_filled(pt, dot_r, with_alpha(base_col, 235));
                    }
                }
            }

            // Draw Application Nodes (left / inner)
            for a in &app_nodes {
                let is_sel = matches!(&state.selection, Some(GraphSelection::App(k)) if k == &a.key);
                let col = if a.blocked {
                    p.red
                } else if a.rate > 4_096.0 {
                    p.green
                } else {
                    p.accent
                };
                if is_sel || p.crt_glow {
                    painter.circle_filled(a.pos, a.radius + 5.0, with_alpha(col, 46));
                }
                painter.circle_filled(a.pos, a.radius, p.card);
                painter.circle_stroke(
                    a.pos,
                    a.radius,
                    Stroke::new(if is_sel { 2.6 } else { 1.8_f32 }, col),
                );
                painter.circle_filled(a.pos, a.radius * 0.36, col);

                let lbl_pos = Pos2::new(a.pos.x - a.radius - 7.0, a.pos.y - 6.0);
                painter.text(
                    lbl_pos,
                    Align2::RIGHT_CENTER,
                    &a.name,
                    prop(11.5),
                    if is_sel { col } else { p.text },
                );
                let meta = if a.rate > 0.0 {
                    format!("{} · {}c", format_rate(a.rate), a.conns)
                } else if a.bytes > 0 {
                    format!("{} · {}c", format_bytes(a.bytes), a.conns)
                } else {
                    format!("{} conn", a.conns)
                };
                painter.text(
                    Pos2::new(a.pos.x - a.radius - 7.0, a.pos.y + 7.0),
                    Align2::RIGHT_CENTER,
                    meta,
                    mono(9.5),
                    p.text_muted,
                );
            }

            // Draw Destination Nodes (right / outer)
            for d in &dest_nodes {
                let is_sel = matches!(&state.selection, Some(GraphSelection::Dest(k)) if k == &d.key);
                let col = if d.blocked {
                    p.red
                } else if d.is_local {
                    p.cyan
                } else {
                    p.purple
                };
                if is_sel || p.crt_glow {
                    painter.circle_filled(d.pos, d.radius + 4.5, with_alpha(col, 44));
                }
                painter.circle_filled(d.pos, d.radius, p.card);
                painter.circle_stroke(
                    d.pos,
                    d.radius,
                    Stroke::new(if is_sel { 2.5 } else { 1.6_f32 }, col),
                );

                let align = if state.layout == GraphLayoutMode::Radial && d.pos.x < center.x {
                    Align2::RIGHT_CENTER
                } else {
                    Align2::LEFT_CENTER
                };
                let dx = if align == Align2::LEFT_CENTER {
                    d.pos.x + d.radius + 7.0
                } else {
                    d.pos.x - d.radius - 7.0
                };
                let short_lbl = truncate_str(&d.label, 30);
                painter.text(
                    Pos2::new(dx, d.pos.y - 5.0),
                    align,
                    short_lbl,
                    mono(10.5),
                    if is_sel { col } else { p.text },
                );
                painter.text(
                    Pos2::new(dx, d.pos.y + 7.0),
                    align,
                    truncate_str(&d.sub, 34),
                    prop(9.5),
                    p.text_muted,
                );
            }
        }

        // Bottom-left mini legend (monospace font guarantees dot glyphs)
        painter.text(
            Pos2::new(rect.min.x + 12.0, rect.max.y - 10.0),
            Align2::LEFT_BOTTOM,
            "Drag nodes or pan · Scroll zoom · Click node/edge to inspect & block   |   ● Active   ● LAN   ● External   -- Blocked",
            mono(9.5),
            p.text_dim,
        );

        // Right-hand Inspector drawer when a node or edge is selected
        if let Some(sel) = state.selection.clone() {
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.set_width(inspector_w);
                p.card_frame().show(ui, |ui| {
                    ui.set_min_height(canvas_h - 24.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("INSPECTOR")
                                .font(mono(11.0))
                                .strong()
                                .color(p.accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                state.selection = None;
                            }
                        });
                    });
                    ui.separator();

                    egui::ScrollArea::vertical()
                        .max_height(canvas_h - 68.0)
                        .show(ui, |ui| match sel {
                            GraphSelection::App(ref ak) => {
                                if let Some(node) = app_nodes.iter().find(|n| &n.key == ak) {
                                    ui.label(egui::RichText::new(&node.name).size(15.0).strong());
                                    if !node.exe_path.is_empty() {
                                        ui.label(
                                            egui::RichText::new(&node.exe_path)
                                                .font(mono(9.5))
                                                .color(p.text_muted),
                                        );
                                    }
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        badge_pill(ui, &format!("{} conns", node.conns), p.accent);
                                        badge_pill(ui, &format_rate(node.rate), p.green);
                                        badge_pill(ui, &format_bytes(node.bytes), p.cyan);
                                    });
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new("Block Entire App:")
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                    let target_path = if node.exe_path.is_empty() {
                                        node.name.clone()
                                    } else {
                                        node.exe_path.clone()
                                    };
                                    quick_block_row(
                                        ui,
                                        p,
                                        hub,
                                        &target_path,
                                        &node.name,
                                        None,
                                        kill_existing,
                                    );
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new("Connected Destinations:")
                                            .size(11.5)
                                            .strong(),
                                    );
                                    for e in edges.iter().filter(|e| app_nodes[e.app_idx].key == *ak) {
                                        let dn = &dest_nodes[e.dest_idx];
                                        ui.add_space(4.0);
                                        egui::Frame::none()
                                            .fill(p.card_alt)
                                            .stroke(Stroke::new(1.0_f32, p.border))
                                            .rounding(Rounding::same(5.0))
                                            .inner_margin(6.0)
                                            .show(ui, |ui| {
                                                ui.label(
                                                    egui::RichText::new(truncate_str(&dn.label, 30))
                                                        .font(mono(10.5))
                                                        .color(if e.blocked { p.red } else { p.text }),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{} · {} · {}",
                                                        dn.sample_ip,
                                                        format_bytes(e.bytes),
                                                        e.rtt.map(|r| format!("{r:.0}ms")).unwrap_or_else(|| "—".into())
                                                    ))
                                                    .font(mono(9.5))
                                                    .color(p.text_muted),
                                                );
                                                quick_block_row(
                                                    ui,
                                                    p,
                                                    hub,
                                                    &target_path,
                                                    &node.name,
                                                    Some(&dn.sample_ip),
                                                    kill_existing,
                                                );
                                            });
                                    }
                                }
                            }
                            GraphSelection::Dest(ref dk) => {
                                if let Some(dn) = dest_nodes.iter().find(|n| &n.key == dk) {
                                    ui.label(egui::RichText::new(&dn.label).font(mono(13.0)).strong());
                                    ui.label(
                                        egui::RichText::new(&dn.sub)
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        badge_pill(ui, &dn.provider, p.purple);
                                        badge_pill(ui, &format!("{} conns", dn.conns), p.accent);
                                        badge_pill(ui, &format_rate(dn.rate), p.green);
                                        badge_pill(ui, &format_bytes(dn.bytes), p.cyan);
                                    });
                                    if state.grouping == GraphGrouping::ByIpDomain {
                                        ui.add_space(8.0);
                                        ui.label(
                                            egui::RichText::new("Block IP Globally (All Apps):")
                                                .size(11.0)
                                                .color(p.text_muted),
                                        );
                                        quick_block_row(
                                            ui,
                                            p,
                                            hub,
                                            "*",
                                            "*",
                                            Some(&dn.sample_ip),
                                            kill_existing,
                                        );
                                    }
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new("Apps Talking to Destination:")
                                            .size(11.5)
                                            .strong(),
                                    );
                                    for e in edges.iter().filter(|e| dest_nodes[e.dest_idx].key == *dk) {
                                        let an = &app_nodes[e.app_idx];
                                        let apath = if an.exe_path.is_empty() {
                                            an.name.clone()
                                        } else {
                                            an.exe_path.clone()
                                        };
                                        ui.add_space(4.0);
                                        egui::Frame::none()
                                            .fill(p.card_alt)
                                            .stroke(Stroke::new(1.0_f32, p.border))
                                            .rounding(Rounding::same(5.0))
                                            .inner_margin(6.0)
                                            .show(ui, |ui| {
                                                ui.label(
                                                    egui::RichText::new(&an.name)
                                                        .strong()
                                                        .color(if e.blocked { p.red } else { p.text }),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "Ports: {:?} · {}",
                                                        e.ports,
                                                        format_bytes(e.bytes)
                                                    ))
                                                    .font(mono(9.5))
                                                    .color(p.text_muted),
                                                );
                                                quick_block_row(
                                                    ui,
                                                    p,
                                                    hub,
                                                    &apath,
                                                    &an.name,
                                                    Some(&e.sample_ip),
                                                    kill_existing,
                                                );
                                            });
                                    }
                                }
                            }
                            GraphSelection::Edge { ref app, ref dest } => {
                                if let Some(e) = edges.iter().find(|e| {
                                    &app_nodes[e.app_idx].key == app
                                        && &dest_nodes[e.dest_idx].key == dest
                                }) {
                                    let an = &app_nodes[e.app_idx];
                                    let dn = &dest_nodes[e.dest_idx];
                                    ui.label(
                                        egui::RichText::new(format!("{}  →  {}", an.name, dn.label))
                                            .strong()
                                            .size(13.0),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "IP: {}  |  Provider: {}",
                                            e.sample_ip, dn.provider
                                        ))
                                        .font(mono(10.0))
                                        .color(p.text_muted),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        badge_pill(ui, &format!("{} conns", e.conns), p.accent);
                                        badge_pill(ui, &format_rate(e.rate), p.green);
                                        if let Some(rtt) = e.rtt {
                                            badge_pill(ui, &format!("{rtt:.0} ms RTT"), p.amber);
                                        }
                                    });
                                    ui.add_space(10.0);
                                    let apath = if an.exe_path.is_empty() {
                                        an.name.clone()
                                    } else {
                                        an.exe_path.clone()
                                    };
                                    ui.label(
                                        egui::RichText::new("Block this App -> IP:")
                                            .size(11.5)
                                            .strong(),
                                    );
                                    quick_block_row(
                                        ui,
                                        p,
                                        hub,
                                        &apath,
                                        &an.name,
                                        Some(&e.sample_ip),
                                        kill_existing,
                                    );
                                    ui.add_space(6.0);
                                    if ui.button("Custom Rule Dialog...").clicked() {
                                        open_rule_req = Some(OpenRuleRequest {
                                            process_path: apath,
                                            process_name: an.name.clone(),
                                            remote_ip: Some(e.sample_ip.clone()),
                                            remote_domain: (dn.label != e.sample_ip
                                                && !dn.key.starts_with("prov:"))
                                            .then(|| dn.label.clone()),
                                            remote_port: e.ports.first().copied(),
                                        });
                                    }
                                }
                            }
                        });
                });
            });
        }
    });

    open_rule_req
}

fn render_bandwidth_charts(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    graph_style: &mut GraphStyle,
    time_axis: &mut TimeAxisMode,
) -> bool {
    let mut style_changed = false;
    egui::ScrollArea::vertical().show(ui, |ui| {
        p.card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Top Applications Bandwidth Timeline (Live)")
                        .strong()
                        .size(13.5),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if graph_style_picker(
                        ui,
                        "traffic_graph_style_cb",
                        graph_style,
                        GraphStyle::TmogOscilloscope,
                        104.0,
                    ) {
                        style_changed = true;
                    }
                    if time_axis_toggle(ui, time_axis) {
                        style_changed = true;
                    }
                    ui.label(
                        egui::RichText::new("Achse / Stil:")
                            .size(10.0)
                            .color(p.text_dim),
                    );
                });
            });
            ui.add_space(4.0);
            if snap.top_app_log.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Waiting for per-app socket byte telemetry (run elevated for full ETW/EStats TCP+UDP rates).",
                    )
                    .color(p.text_muted),
                );
            } else {
                oscilloscope_multi_log(
                    ui,
                    p,
                    230.0,
                    &snap.top_app_log,
                    |v| format_rate(v as f64),
                    *graph_style,
                    *time_axis,
                );
            }
        });

        ui.add_space(10.0);

        ui.columns(2, |cols| {
            // Provider breakdown
            cols[0].group(|ui| {
                ui.label(egui::RichText::new("Connections by Provider / ASN").strong());
                ui.add_space(4.0);
                let mut prov_map: HashMap<&str, (usize, u64)> = HashMap::new();
                for c in &snap.connections {
                    if c.active && !c.state.is_listening() && c.remote_port != 0 {
                        let e = prov_map.entry(c.provider.as_str()).or_default();
                        e.0 += 1;
                        e.1 += c.bytes_sent + c.bytes_recv;
                    }
                }
                let mut list: Vec<(&str, usize, u64)> =
                    prov_map.into_iter().map(|(k, (c, b))| (k, c, b)).collect();
                list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
                let max_c = list.first().map(|x| x.1).unwrap_or(1).max(1) as f32;
                for (i, (prov, cnt, bytes)) in list.into_iter().take(12).enumerate() {
                    ui.horizontal(|ui| {
                        ui.set_min_height(20.0);
                        ui.add_sized(
                            [135.0, 18.0],
                            egui::Label::new(egui::RichText::new(prov).size(11.5)).truncate(),
                        );
                        crate::ui::charts::segmented_bar(
                            ui,
                            p,
                            16.0,
                            cnt as f32 / max_c,
                            with_alpha(p.series_color(i), 170),
                            &format!("{cnt} conn"),
                            &format_bytes(bytes),
                        );
                    });
                }
            });

            // Protocol & Encryption breakdown
            cols[1].group(|ui| {
                ui.label(egui::RichText::new("Active Protocols & Encryption").strong());
                ui.add_space(4.0);
                let mut enc_map: HashMap<String, usize> = HashMap::new();
                let mut v4 = 0usize;
                let mut v6 = 0usize;
                for c in &snap.connections {
                    if c.active && !c.state.is_listening() && c.remote_port != 0 {
                        *enc_map.entry(c.encryption.to_string()).or_default() += 1;
                        if c.ip_version == 6 {
                            v6 += 1;
                        } else {
                            v4 += 1;
                        }
                    }
                }
                let total_ip = (v4 + v6).max(1) as f32;
                crate::ui::charts::segmented_bar(
                    ui,
                    p,
                    18.0,
                    v4 as f32 / total_ip,
                    with_alpha(p.accent, 185),
                    &format!("IPv4: {v4}"),
                    &format!("IPv6: {v6}"),
                );
                ui.add_space(8.0);
                let mut elist: Vec<(String, usize)> = enc_map.into_iter().collect();
                elist.sort_by(|a, b| b.1.cmp(&a.1));
                let emax = elist.first().map(|x| x.1).unwrap_or(1).max(1) as f32;
                for (i, (label, cnt)) in elist.into_iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [105.0, 18.0],
                            egui::Label::new(egui::RichText::new(label).font(mono(10.5))).truncate(),
                        );
                        crate::ui::charts::segmented_bar(
                            ui,
                            p,
                            15.0,
                            cnt as f32 / emax,
                            with_alpha(p.series_color(i + 1), 170),
                            &format!("{cnt}"),
                            "",
                        );
                    });
                }
            });
        });
    });
    style_changed
}

/// Reusable 1-click Permanent & Temporary Block button strip!
pub fn quick_block_row(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    hub: &TelemetryHub,
    process_path: &str,
    process_name: &str,
    remote_ip: Option<&str>,
    kill_existing: bool,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let mk_and_send = |ttl: Option<u64>| {
            let id = hub.next_rule_id();
            let rule = if let Some(ip) = remote_ip {
                AccessRule::new_app_ip(
                    id,
                    process_path,
                    process_name,
                    ip,
                    RuleAction::Block,
                    RuleDirection::Both,
                    ttl,
                )
            } else {
                let mut r = AccessRule::new(id, process_path, RuleAction::Block);
                r.process_name = process_name.to_string();
                if let Some(secs) = ttl {
                    r.temporary = true;
                    r.ttl_seconds = secs;
                    r.expires_at = Some(
                        crate::types::current_timestamp_ms()
                            .saturating_add(secs.saturating_mul(1000)),
                    );
                }
                r
            };
            hub.send(HubCommand::UpsertRule {
                rule,
                kill_existing,
            });
        };

        let perm_fill = if p.is_light {
            p.red
        } else {
            Color32::from_rgb(184, 34, 48)
        };
        if ui
            .add(
                egui::Button::new(
                    egui::RichText::new("Perm")
                        .size(10.0)
                        .color(Color32::WHITE)
                        .strong(),
                )
                .fill(perm_fill)
                .min_size(Vec2::new(38.0, 20.0)),
            )
            .on_hover_text("Block permanently (survives reboot via WFP / saved config)")
            .clicked()
        {
            mk_and_send(None);
        }
        let tmp_a = if p.is_light { 22 } else { 28 };
        let tmp_bg = crate::ui::theme::blend_over(with_alpha(p.amber, tmp_a), p.card_alt);
        let tmp_fg = crate::ui::theme::ensure_contrast(p.amber, tmp_bg, 4.8);
        for (lbl, secs) in [("5m", 300u64), ("15m", 900), ("1h", 3600)] {
            if ui
                .add(
                    egui::Button::new(egui::RichText::new(lbl).size(10.0).color(tmp_fg))
                        .fill(tmp_bg)
                        .stroke(Stroke::new(
                            1.0_f32,
                            crate::ui::theme::blend_over(with_alpha(tmp_fg, 120), p.card_alt),
                        ))
                        .min_size(Vec2::new(28.0, 20.0)),
                )
                .on_hover_text(format!("Temporarily block for {lbl} (auto-unblocks)"))
                .clicked()
            {
                mk_and_send(Some(secs));
            }
        }
    });
}

fn bezier_controls(a: Pos2, b: Pos2, mode: GraphLayoutMode, center: Pos2) -> (Pos2, Pos2) {
    match mode {
        GraphLayoutMode::Bipartite => {
            let dx = (b.x - a.x) * 0.45;
            (Pos2::new(a.x + dx, a.y), Pos2::new(b.x - dx, b.y))
        }
        GraphLayoutMode::Radial => {
            let c1 = a.lerp(center, -0.18);
            let c2 = b.lerp(center, 0.25);
            (c1, c2)
        }
    }
}

fn eval_cubic(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, t: f32) -> Pos2 {
    let u = 1.0 - t;
    let tt = t * t;
    let uu = u * u;
    let uuu = uu * u;
    let ttt = tt * t;
    Pos2::new(
        uuu * p0.x + 3.0 * uu * t * p1.x + 3.0 * u * tt * p2.x + ttt * p3.x,
        uuu * p0.y + 3.0 * uu * t * p1.y + 3.0 * u * tt * p2.y + ttt * p3.y,
    )
}

fn hit_test_node(pos: Pos2, apps: &[AppNode], dests: &[DestNode]) -> Option<String> {
    for a in apps {
        if pos.distance(a.pos) <= a.radius + 6.0 {
            return Some(format!("a:{}", a.key));
        }
    }
    for d in dests {
        if pos.distance(d.pos) <= d.radius + 6.0 {
            return Some(format!("d:{}", d.key));
        }
    }
    None
}

fn hit_test_edge<'a>(
    pos: Pos2,
    edges: &'a [GraphEdge],
    apps: &[AppNode],
    dests: &[DestNode],
) -> Option<&'a GraphEdge> {
    let mut best: Option<(f32, &'a GraphEdge)> = None;
    for e in edges {
        let a = apps[e.app_idx].pos;
        let b = dests[e.dest_idx].pos;
        let d = dist_to_segment(pos, a, b);
        if d < 9.0 && best.map(|(bd, _)| d < bd).unwrap_or(true) {
            best = Some((d, e));
        }
    }
    best.map(|(_, e)| e)
}

fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 < 0.001 {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    p.distance(a + ab * t)
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
