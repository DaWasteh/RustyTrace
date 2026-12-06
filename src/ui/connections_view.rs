//! Live Network Connections view + Grouping (Flat / By App / By IP) + Web/DNS Cache & Domain Trie tools.
use crate::core::rule_engine::AccessRule;
use crate::platform::{LiveConnection, SocketState};
use crate::suffix_trie::{DomainSuffixTrieSet, RegexIndex};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::trace_file::TraceFile;
use crate::types::{Direction, DnsSecurityTag, ProtocolType, RuleAction, RuleDirection};
use crate::ui::charts::{badge_pill, format_bytes, format_rate_compact, format_time_hms};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::{quick_block_row, OpenRuleRequest};
use eframe::egui::{self, Color32, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSubTab {
    Connections,
    WebTraffic,
    DnsCache,
    DomainTrie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnGroupMode {
    Flat,
    ByApp,
    ByIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSortCol {
    App,
    Proto,
    State,
    RemoteIp,
    Domain,
    Port,
    Sent,
    Recv,
    Rate,
    Rtt,
}

#[derive(Default)]
pub struct ConnectionsViewAction {
    pub open_rule: Option<OpenRuleRequest>,
    pub goto_process_pid: Option<u32>,
    pub goto_rule_id: Option<u32>,
    pub load_trace: Option<TraceFile>,
    pub close_trace: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnDirectionFilter {
    All,
    Outbound,
    Inbound,
}

pub struct ConnectionsViewState {
    pub sub_tab: ConnSubTab,
    pub group_mode: ConnGroupMode,
    pub search: String,
    pub active_only: bool,
    pub show_listening: bool,
    pub show_loopback: bool,
    pub external_only: bool,
    pub doh_or_direct_only: bool,
    pub group_duplicates: bool,
    pub dir_filter: ConnDirectionFilter,
    pub adapter_filter: Option<String>,
    pub proto_filter: Option<ProtocolType>,
    pub blocked_only: bool,
    pub sort_col: ConnSortCol,
    pub sort_asc: bool,
    pub selected_key: Option<String>,
    pub dns_search: String,
    pub dns_show_log: bool,
    pub focus_search: bool,
    pub status_msg: Option<String>,
    // Interactive DomainSuffixTrie + RegexIndex tester
    pub trie_input: String,
    pub trie_test_domain: String,
    pub trie_entries: Vec<String>,
    pub trie_error: Option<String>,
    pub trie_result: Option<String>,
    pub trie_set: DomainSuffixTrieSet,
    pub regex_index: RegexIndex,
}

impl Default for ConnectionsViewState {
    fn default() -> Self {
        let mut trie_set = DomainSuffixTrieSet::new();
        let mut regex_index = RegexIndex::new();
        let defaults = vec![
            "doubleclick.net".to_string(),
            "googlesyndication.com".to_string(),
            "*.telemetry.microsoft.com".to_string(),
            "/^ads\\..+/".to_string(),
        ];
        for d in &defaults {
            let _ = add_pattern_to_indexes(d, &mut trie_set, &mut regex_index);
        }
        Self {
            sub_tab: ConnSubTab::Connections,
            group_mode: ConnGroupMode::Flat,
            search: String::new(),
            active_only: true,
            show_listening: false,
            show_loopback: false,
            external_only: false,
            doh_or_direct_only: false,
            group_duplicates: false,
            dir_filter: ConnDirectionFilter::All,
            adapter_filter: None,
            proto_filter: None,
            blocked_only: false,
            sort_col: ConnSortCol::Rate,
            sort_asc: false,
            selected_key: None,
            dns_search: String::new(),
            dns_show_log: false,
            focus_search: false,
            status_msg: None,
            trie_input: String::new(),
            trie_test_domain: "ads.doubleclick.net".to_string(),
            trie_entries: defaults,
            trie_error: None,
            trie_result: None,
            trie_set,
            regex_index,
        }
    }
}

fn add_pattern_to_indexes(
    raw: &str,
    trie: &mut DomainSuffixTrieSet,
    re: &mut RegexIndex,
) -> Result<(), String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("Pattern cannot be empty.".to_string());
    }
    if t.starts_with('/') {
        re.try_add(t)?;
    } else if let Some(exact) = t.strip_prefix('=') {
        let clean = exact.trim().trim_matches('.');
        if clean.is_empty() || clean.chars().any(char::is_whitespace) {
            return Err(format!("Invalid exact domain pattern '{t}'."));
        }
        trie.add_exact(t);
    } else if let Some(wild) = t.strip_prefix("*.") {
        let clean = wild.trim().trim_matches('.');
        if clean.is_empty() || clean.chars().any(char::is_whitespace) {
            return Err(format!("Invalid wildcard domain pattern '{t}'."));
        }
        trie.add_wildcard(t);
    } else {
        let clean = t.trim_matches('.');
        if clean.is_empty() || clean.chars().any(char::is_whitespace) {
            return Err(format!("Invalid domain suffix pattern '{t}'."));
        }
        trie.add_suffix(clean);
    }
    Ok(())
}

fn rebuild_trie_indexes(state: &mut ConnectionsViewState) {
    state.trie_set.clear();
    state.regex_index.clear();
    for pat in &state.trie_entries {
        let _ = add_pattern_to_indexes(pat, &mut state.trie_set, &mut state.regex_index);
    }
}

pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    loaded_trace: Option<&TraceFile>,
) -> ConnectionsViewAction {
    let mut actions = ConnectionsViewAction::default();
    // Top sub-tab & action bar
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.sub_tab,
                ConnSubTab::Connections,
                format!(
                    "Connections ({})",
                    snap.active_tcp_count + snap.active_udp_count
                ),
            );
            ui.selectable_value(&mut state.sub_tab, ConnSubTab::WebTraffic, "Web (HTTP/S & QUIC)");
            ui.selectable_value(
                &mut state.sub_tab,
                ConnSubTab::DnsCache,
                format!("DNS Cache ({})", snap.dns_entries.len()),
            );
            ui.selectable_value(&mut state.sub_tab, ConnSubTab::DomainTrie, "Domain Matcher");

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Export CSV").clicked() {
                    match export_connections_csv(&snap.connections) {
                        Ok(path) => state.status_msg = Some(format!("CSV saved: {path}")),
                        Err(e) => state.status_msg = Some(format!("Export failed: {e}")),
                    }
                }
                if ui.small_button("Save .rtrace").clicked() {
                    match save_rtrace_snapshot(&snap.connections) {
                        Ok(path) => state.status_msg = Some(format!("Trace saved: {path}")),
                        Err(e) => state.status_msg = Some(format!("Save failed: {e}")),
                    }
                }
                if ui
                    .small_button("Open .rtrace")
                    .on_hover_text("Load and inspect a saved .rtrace capture file")
                    .clicked()
                {
                    if let Some(path_str) = crate::platform::pick_open_file(
                        "Open RustyTrace capture",
                        "RustyTrace Capture (*.rtrace)\0*.rtrace\0JSON (*.json)\0*.json\0All files (*.*)\0*.*\0\0",
                    ) {
                        match TraceFile::load(std::path::Path::new(&path_str)) {
                            Ok(tf) => {
                                state.status_msg = Some(format!(
                                    "Loaded {} flow(s) from {}",
                                    tf.flows.len(),
                                    path_str
                                ));
                                state.sub_tab = ConnSubTab::Connections;
                                actions.load_trace = Some(tf);
                            }
                            Err(e) => {
                                state.status_msg = Some(format!("Failed to load trace: {e}"));
                            }
                        }
                    }
                }
                if ui.small_button("Clear Closed").clicked() {
                    hub.send(HubCommand::ClearClosedConnections);
                }
            });
        });
        if let Some(ref msg) = state.status_msg {
            ui.label(egui::RichText::new(msg).font(mono(10.0)).color(p.green));
        }
    });

    // If a `.rtrace` capture file is loaded, allow inspecting its recorded flows directly.
    if let Some(tf) = loaded_trace {
        ui.add_space(4.0);
        egui::Frame::none()
            .fill(with_alpha(p.amber, if p.is_light { 20 } else { 28 }))
            .stroke(Stroke::new(1.0_f32, p.amber))
            .rounding(5.0)
            .inner_margin(6.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Viewing trace file: {} flows · host {} · {}",
                            tf.flows.len(),
                            tf.metadata.hostname,
                            tf.metadata.created_at
                        ))
                        .size(11.0)
                        .strong()
                        .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Return to Live").clicked() {
                            actions.close_trace = true;
                        }
                    });
                });
            });
        if state.sub_tab == ConnSubTab::Connections {
            ui.add_space(6.0);
            render_trace_replay_table(ui, p, tf, state);
            return actions;
        }
    }

    ui.add_space(6.0);

    match state.sub_tab {
        ConnSubTab::Connections => {
            render_connections_tab(ui, p, snap, hub, state, kill_existing, false, &mut actions);
        }
        ConnSubTab::WebTraffic => {
            render_connections_tab(ui, p, snap, hub, state, kill_existing, true, &mut actions);
        }
        ConnSubTab::DnsCache => {
            actions.open_rule = render_dns_cache_tab(ui, p, snap, hub, state, kill_existing);
        }
        ConnSubTab::DomainTrie => {
            actions.open_rule = render_domain_trie_tab(ui, p, state);
        }
    }

    actions
}

fn render_trace_replay_table(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    tf: &TraceFile,
    state: &mut ConnectionsViewState,
) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Filter trace flows (multi-term: app ip port proto)...")
                .desired_width(300.0),
        );
        if !state.search.is_empty() && ui.small_button("×").clicked() {
            state.search.clear();
        }
    });
    ui.add_space(4.0);
    let terms: Vec<String> = state
        .search
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let rows: Vec<_> = tf
        .flows
        .iter()
        .filter(|f| {
            terms.iter().all(|t| {
                f.process_name.to_lowercase().contains(t)
                    || f.process_pid.to_string().contains(t)
                    || f.remote_ip.to_lowercase().contains(t)
                    || f.local_ip.to_lowercase().contains(t)
                    || f.remote_port.to_string().contains(t)
                    || f.protocol.to_string().to_lowercase().contains(t)
                    || f.direction.to_lowercase().contains(t)
            })
        })
        .collect();
    ui.label(
        egui::RichText::new(format!("Showing {} of {} recorded flow(s)", rows.len(), tf.flows.len()))
            .font(mono(10.0))
            .color(p.text_dim),
    );
    ui.add_space(2.0);
    p.card_frame_compact().show(ui, |ui| {
        egui::Frame::none()
            .fill(p.header_bg)
            .inner_margin(egui::Margin::symmetric(8.0, 5.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add_sized([155.0, 18.0], egui::Label::new(egui::RichText::new("Application / PID").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([50.0, 18.0], egui::Label::new(egui::RichText::new("Proto").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([74.0, 18.0], egui::Label::new(egui::RichText::new("Direction").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([140.0, 18.0], egui::Label::new(egui::RichText::new("Local").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([140.0, 18.0], egui::Label::new(egui::RichText::new("Remote").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([72.0, 18.0], egui::Label::new(egui::RichText::new("Sent").font(mono(10.0)).color(p.text_muted)));
                    ui.add_sized([72.0, 18.0], egui::Label::new(egui::RichText::new("Recv").font(mono(10.0)).color(p.text_muted)));
                    ui.label(egui::RichText::new("Encryption").font(mono(10.0)).color(p.text_muted));
                });
            });
        egui::ScrollArea::both()
            .max_height(ui.available_height().max(240.0))
            .auto_shrink([false, false])
            .show_rows(ui, 24.0, rows.len(), |ui, range| {
                for idx in range {
                    let f = rows[idx];
                    let bg = p.row_bg(false, false, idx % 2 == 1);
                    egui::Frame::none()
                        .fill(bg)
                        .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_sized([155.0, 18.0], egui::Label::new(egui::RichText::new(format!("{} ({})", f.process_name, f.process_pid)).size(10.5)).truncate());
                                ui.add_sized([50.0, 18.0], egui::Label::new(egui::RichText::new(f.protocol.to_string()).font(mono(10.0)).color(p.accent)));
                                ui.add_sized([74.0, 18.0], egui::Label::new(egui::RichText::new(&f.direction).font(mono(9.5)).color(if f.direction.eq_ignore_ascii_case("INBOUND") { p.amber } else { p.cyan })));
                                ui.add_sized([140.0, 18.0], egui::Label::new(egui::RichText::new(format!("{}:{}", f.local_ip, f.local_port)).font(mono(9.5)).color(p.text_muted)).truncate());
                                ui.add_sized([140.0, 18.0], egui::Label::new(egui::RichText::new(format!("{}:{}", f.remote_ip, f.remote_port)).font(mono(9.5))).truncate());
                                ui.add_sized([72.0, 18.0], egui::Label::new(egui::RichText::new(format_bytes(f.metrics.bytes_sent)).font(mono(9.5)).color(p.text_muted)));
                                ui.add_sized([72.0, 18.0], egui::Label::new(egui::RichText::new(format_bytes(f.metrics.bytes_received)).font(mono(9.5)).color(p.text_muted)));
                                ui.label(egui::RichText::new(f.encryption_type.to_string()).font(mono(9.5)).color(p.text_dim));
                            });
                        });
                }
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_connections_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    web_only: bool,
    actions: &mut ConnectionsViewAction,
) {
    // Filter row
    ui.horizontal_wrapped(|ui| {
        let search_resp = ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Search (multi-term: chrome 443 https)...")
                .desired_width(235.0),
        );
        if state.focus_search {
            search_resp.request_focus();
            state.focus_search = false;
        }
        if !state.search.is_empty() && ui.small_button("×").clicked() {
            state.search.clear();
        }
        ui.separator();
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::Flat, "Flat");
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::ByApp, "By App");
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::ByIp, "By IP");
        ui.separator();
        ui.checkbox(&mut state.active_only, "Active");
        if !web_only {
            ui.checkbox(&mut state.show_listening, "Listening");
        }
        ui.checkbox(&mut state.external_only, "External only")
            .on_hover_text("Hide LAN, loopback, link-local, and multicast addresses");
        if !state.external_only {
            ui.checkbox(&mut state.show_loopback, "Loopback");
        }
        ui.checkbox(&mut state.blocked_only, "Blocked");
        ui.checkbox(&mut state.doh_or_direct_only, "DoH/Direct")
            .on_hover_text("Show only DoH, DoT, or direct-IP (no forward DNS) connections");
        if state.group_mode == ConnGroupMode::Flat {
            ui.checkbox(&mut state.group_duplicates, "Collapse ×N")
                .on_hover_text("Collapse multiple ephemeral sockets to the same destination into one row");
        }
        ui.separator();
        ui.selectable_value(&mut state.proto_filter, None, "All");
        ui.selectable_value(&mut state.proto_filter, Some(ProtocolType::Tcp), "TCP");
        ui.selectable_value(&mut state.proto_filter, Some(ProtocolType::Udp), "UDP");
        ui.separator();
        ui.selectable_value(
            &mut state.dir_filter,
            ConnDirectionFilter::All,
            egui::RichText::new("↕").font(mono(10.5)),
        )
        .on_hover_text("All directions (outbound & inbound)");
        ui.selectable_value(
            &mut state.dir_filter,
            ConnDirectionFilter::Outbound,
            egui::RichText::new(format!("↑{}", snap.outbound_count)).font(mono(10.0)),
        )
        .on_hover_text("Outbound connections");
        ui.selectable_value(
            &mut state.dir_filter,
            ConnDirectionFilter::Inbound,
            egui::RichText::new(format!("↓{}", snap.inbound_count)).font(mono(10.0)),
        )
        .on_hover_text("Inbound connections (matched against active listeners)");

        // Network adapter filter dropdown
        if !snap.nics.is_empty() {
            ui.separator();
            let cur_lbl = state
                .adapter_filter
                .as_deref()
                .unwrap_or("All Adapters");
            egui::ComboBox::from_id_salt("conn_adapter_filter_cb")
                .selected_text(egui::RichText::new(cur_lbl).size(10.0))
                .width(108.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.adapter_filter, None, "All Adapters");
                    for nic in &snap.nics {
                        if nic.ips.is_empty() {
                            continue;
                        }
                        ui.selectable_value(
                            &mut state.adapter_filter,
                            Some(nic.name.clone()),
                            &nic.name,
                        );
                    }
                });
        }
    });

    ui.add_space(4.0);

    // Precompute selected adapter bare IP strings (strip `/prefix`).
    let adapter_ips: Option<Vec<String>> = state.adapter_filter.as_ref().and_then(|name| {
        snap.nics.iter().find(|n| &n.name == name).map(|n| {
            n.ips
                .iter()
                .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_lowercase())
                .collect()
        })
    });

    let terms: Vec<String> = state
        .search
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let mut filtered: Vec<&LiveConnection> = snap
        .connections
        .iter()
        .filter(|c| {
            if state.active_only && !c.active {
                return false;
            }
            if web_only {
                if !matches!(c.remote_port, 80 | 443 | 8080 | 8443 | 3000 | 5000 | 8000)
                    || c.state.is_listening()
                {
                    return false;
                }
            } else if !state.show_listening && c.state.is_listening() {
                return false;
            }
            if state.external_only && c.is_local {
                return false;
            }
            if !state.show_loopback
                && (c.remote_ip == "127.0.0.1"
                    || c.remote_ip == "::1"
                    || c.remote_ip == "0.0.0.0" && !c.state.is_listening()
                    || c.remote_ip == "::" && !c.state.is_listening())
            {
                return false;
            }
            if let Some(pf) = state.proto_filter {
                if c.protocol != pf {
                    return false;
                }
            }
            match state.dir_filter {
                ConnDirectionFilter::All => {}
                ConnDirectionFilter::Outbound => {
                    if c.direction == Direction::Inbound {
                        return false;
                    }
                }
                ConnDirectionFilter::Inbound => {
                    if c.direction != Direction::Inbound {
                        return false;
                    }
                }
            }
            if let Some(ref aips) = adapter_ips {
                let loc = c.local_ip.to_lowercase();
                if !aips.iter().any(|ip| ip == &loc) {
                    return false;
                }
            }
            if state.blocked_only && c.matched_rule_action != Some(RuleAction::Block) {
                return false;
            }
            if state.doh_or_direct_only && c.dns_tag.is_none() {
                return false;
            }
            if !terms.is_empty() {
                let all_hit = terms.iter().all(|q| {
                    c.process_name.to_lowercase().contains(q)
                        || c.process_path.to_lowercase().contains(q)
                        || c.pid.to_string().contains(q)
                        || c.remote_ip.to_lowercase().contains(q)
                        || c.local_ip.to_lowercase().contains(q)
                        || c.remote_port.to_string().contains(q)
                        || c.local_port.to_string().contains(q)
                        || c.provider.to_lowercase().contains(q)
                        || c.protocol.to_string().to_lowercase().contains(q)
                        || c.direction.to_string().to_lowercase().contains(q)
                        || c.service_name
                            .as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(q))
                        || c.dns_tag
                            .is_some_and(|t| t.short_label().to_lowercase().contains(q))
                        || c.remote_domain
                            .as_deref()
                            .is_some_and(|d| d.to_lowercase().contains(q))
                        || c.remote_aliases
                            .iter()
                            .any(|a| a.to_lowercase().contains(q))
                });
                if !all_hit {
                    return false;
                }
            }
            true
        })
        .collect();

    // Sort
    filtered.sort_by(|a, b| {
        let ord = match state.sort_col {
            ConnSortCol::App => a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()),
            ConnSortCol::Proto => a.protocol.to_string().cmp(&b.protocol.to_string()),
            ConnSortCol::State => a.state.label().cmp(b.state.label()),
            ConnSortCol::RemoteIp => a.remote_ip.cmp(&b.remote_ip),
            ConnSortCol::Domain => a
                .remote_domain
                .as_deref()
                .unwrap_or(&a.provider)
                .cmp(b.remote_domain.as_deref().unwrap_or(&b.provider)),
            ConnSortCol::Port => a.remote_port.cmp(&b.remote_port),
            ConnSortCol::Sent => a.bytes_sent.cmp(&b.bytes_sent),
            ConnSortCol::Recv => a.bytes_recv.cmp(&b.bytes_recv),
            ConnSortCol::Rate => (a.tx_rate_bps + a.rx_rate_bps)
                .partial_cmp(&(b.tx_rate_bps + b.rx_rate_bps))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| (a.bytes_sent + a.bytes_recv).cmp(&(b.bytes_sent + b.bytes_recv))),
            ConnSortCol::Rtt => a
                .rtt_ms
                .unwrap_or(-1.0)
                .partial_cmp(&b.rtt_ms.unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal),
        };
        let directed = if state.sort_asc { ord } else { ord.reverse() };
        directed.then_with(|| a.key.cmp(&b.key))
    });

    let doh_cnt = filtered
        .iter()
        .filter(|c| matches!(c.dns_tag, Some(DnsSecurityTag::DoH | DnsSecurityTag::DoT)))
        .count();
    ui.label(
        egui::RichText::new(format!(
            "Showing {} connection(s)  ·  ↑{} out · ↓{} in  ·  Session seen: {}  ·  {}  ·  {}",
            filtered.len(),
            snap.outbound_count,
            snap.inbound_count,
            snap.total_connections_seen,
            if doh_cnt > 0 {
                format!("{doh_cnt} DoH/DoT")
            } else {
                "Click a row to inspect".to_string()
            },
            snap.net_mode_label
        ))
        .font(mono(10.0))
        .color(p.text_dim),
    );
    ui.add_space(2.0);

    // Optional right-side Connection Detail Inspector drawer (when a row is selected)
    let selected_conn: Option<LiveConnection> = state
        .selected_key
        .as_deref()
        .and_then(|k| snap.connections.iter().find(|c| c.key == k))
        .cloned();
    let show_drawer = selected_conn.is_some() && ui.available_width() >= 900.0;
    let drawer_w = 316.0;
    let table_w = if show_drawer {
        (ui.available_width() - drawer_w - 8.0).max(520.0)
    } else {
        ui.available_width()
    };
    let avail_h = ui.available_height().max(240.0);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(table_w, avail_h),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_width(table_w);
                ui.set_max_width(table_w);
                let or = match state.group_mode {
                    ConnGroupMode::Flat => render_flat_table(
                        ui,
                        p,
                        &filtered,
                        hub,
                        state,
                        kill_existing,
                        snap.elevated,
                        table_w,
                        actions,
                    ),
                    ConnGroupMode::ByApp => {
                        render_grouped_by_app(ui, p, &filtered, hub, kill_existing)
                    }
                    ConnGroupMode::ByIp => {
                        render_grouped_by_ip(ui, p, &filtered, hub, kill_existing)
                    }
                };
                if or.is_some() {
                    actions.open_rule = or;
                }
            },
        );
        if let Some(ref sel) = selected_conn {
            if show_drawer {
                ui.add_space(4.0);
                render_connection_inspector(ui, p, sel, hub, state, kill_existing, snap.elevated, drawer_w, avail_h, actions);
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_flat_table(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[&LiveConnection],
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    elevated: bool,
    max_w: f32,
    actions: &mut ConnectionsViewAction,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;

    // Optionally collapse duplicate ephemeral sockets sharing (pid, local_ip, remote_ip, remote_port, proto, direction).
    let mut display_rows: Vec<(&LiveConnection, usize)> = Vec::with_capacity(rows.len());
    if state.group_duplicates {
        let mut seen_idx: std::collections::HashMap<(u32, &str, &str, u16, ProtocolType, Direction), usize> =
            std::collections::HashMap::new();
        for &c in rows {
            let gk = (c.pid, c.local_ip.as_str(), c.remote_ip.as_str(), c.remote_port, c.protocol, c.direction);
            if let Some(&pos) = seen_idx.get(&gk) {
                display_rows[pos].1 += 1;
            } else {
                seen_idx.insert(gk, display_rows.len());
                display_rows.push((c, 1));
            }
        }
    } else {
        for &c in rows {
            display_rows.push((c, 1));
        }
    }

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            let inner_w = (max_w - 2.0).max(260.0);
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            let scroll_h = (ui.available_height() - 32.0).max(200.0);
            egui::ScrollArea::horizontal()
                .id_salt("conn_flat_h_scroll")
                .max_width(inner_w)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Sticky table header (scrolls horizontally in lockstep with rows)
                    egui::Frame::none()
                        .fill(p.header_bg)
                        .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                sort_hdr(ui, p, state, ConnSortCol::App, "Application / PID", 140.0);
                                sort_hdr(ui, p, state, ConnSortCol::Proto, "Proto", 44.0);
                                sort_hdr(ui, p, state, ConnSortCol::State, "State", 84.0);
                                sort_hdr(ui, p, state, ConnSortCol::RemoteIp, "Remote IP", 122.0);
                                sort_hdr(ui, p, state, ConnSortCol::Port, "Port / Svc", 86.0);
                                sort_hdr(ui, p, state, ConnSortCol::Domain, "Domain / Provider", 176.0);
                                sort_hdr(ui, p, state, ConnSortCol::Rate, "Rate ↑/↓", 92.0);
                                sort_hdr(ui, p, state, ConnSortCol::Sent, "Sent", 66.0);
                                sort_hdr(ui, p, state, ConnSortCol::Recv, "Recv", 66.0);
                                sort_hdr(ui, p, state, ConnSortCol::Rtt, "RTT", 44.0);
                                ui.label(
                                    egui::RichText::new("Block / Control")
                                        .font(mono(10.0))
                                        .color(p.text_muted),
                                );
                            });
                        });

                    let row_h = 26.0;
                    egui::ScrollArea::vertical()
                        .id_salt("conn_flat_v_scroll")
                        .max_height(scroll_h)
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, display_rows.len(), |ui, range| {
                    for idx in range {
                        let (c, dup_count) = display_rows[idx];
                        let is_sel = state.selected_key.as_deref() == Some(c.key.as_str());
                        let is_blocked = c.matched_rule_action == Some(RuleAction::Block);
                        let base_row = p.row_bg(is_sel, false, idx % 2 == 1);
                        let bg = if is_blocked {
                            let a = if p.is_light {
                                if is_sel { 36 } else { 18 }
                            } else if is_sel {
                                48
                            } else {
                                24
                            };
                            crate::ui::theme::blend_over(with_alpha(p.red, a), base_row)
                        } else {
                            base_row
                        };

                        egui::Frame::none()
                            .fill(bg)
                            .inner_margin(egui::Margin::symmetric(8.0, 2.0))
                            .show(ui, |ui| {
                                ui.set_min_height(row_h - 4.0);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;

                                    // App + PID + Direction arrow (mono arrow avoids missing glyph in proportional font)
                                    let dir_sym = if c.direction == Direction::Inbound {
                                        "↓"
                                    } else {
                                        "↑"
                                    };
                                    let app_lbl = if dup_count > 1 {
                                        format!("{} ({}) ×{dup_count}", c.process_name, c.pid)
                                    } else {
                                        format!("{} ({})", c.process_name, c.pid)
                                    };
                                    ui.label(
                                        egui::RichText::new(dir_sym)
                                            .font(mono(10.0))
                                            .color(if c.direction == Direction::Inbound {
                                                p.amber
                                            } else {
                                                p.cyan
                                            }),
                                    );
                                    let app_resp = ui
                                        .add_sized(
                                            [128.0, 20.0],
                                            egui::Label::new(
                                                egui::RichText::new(app_lbl)
                                                    .size(11.0)
                                                    .color(if is_blocked {
                                                        p.red
                                                    } else if c.direction == Direction::Inbound {
                                                        p.amber
                                                    } else {
                                                        p.text
                                                    }),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_text(format!(
                                            "{}\nDirection: {}\nLocal: {}:{}\nFirst seen: {} · Seen: ×{}\nEncryption: {}\nClick to open Inspector · Right-click for menu",
                                            c.process_path,
                                            c.direction,
                                            c.local_ip,
                                            c.local_port,
                                            format_time_hms(c.first_seen_ms),
                                            c.seen_count.max(1),
                                            c.encryption
                                        ));
                                    if app_resp.clicked() {
                                        state.selected_key = Some(c.key.clone());
                                    }
                                    app_resp.context_menu(|ui| {
                                        if ui.button("Inspect Connection").clicked() {
                                            state.selected_key = Some(c.key.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy Remote IP:Port").clicked() {
                                            ui.ctx().copy_text(format!("{}:{}", c.remote_ip, c.remote_port));
                                            state.status_msg = Some(format!("Copied {}:{}", c.remote_ip, c.remote_port));
                                            ui.close_menu();
                                        }
                                        if let Some(ref dom) = c.remote_domain {
                                            if ui.button("Copy Domain").clicked() {
                                                ui.ctx().copy_text(dom.clone());
                                                ui.close_menu();
                                            }
                                        }
                                        if c.remote_port != 0 && !c.is_local && ui.button("Traceroute to IP").clicked() {
                                            state.selected_key = Some(c.key.clone());
                                            hub.traceroute.start(&c.remote_ip);
                                            ui.close_menu();
                                        }
                                        ui.separator();
                                        if ui.button(format!("Go to Process (PID {})", c.pid)).clicked() {
                                            actions.goto_process_pid = Some(c.pid);
                                            ui.close_menu();
                                        }
                                        if let Some(rid) = c.matched_rule_id {
                                            if ui.button(format!("Go to Rule #{rid}")).clicked() {
                                                actions.goto_rule_id = Some(rid);
                                                ui.close_menu();
                                            }
                                        }
                                    });

                                    // Proto
                                    let pcol = if c.protocol == ProtocolType::Udp {
                                        p.purple
                                    } else {
                                        p.accent
                                    };
                                    ui.add_sized(
                                        [44.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "{}{}",
                                                c.protocol,
                                                if c.ip_version == 6 { "6" } else { "" }
                                            ))
                                            .font(mono(10.0))
                                            .color(pcol),
                                        ),
                                    );

                                    // State
                                    let scol = match c.state {
                                        SocketState::Established | SocketState::UdpActive => p.green,
                                        SocketState::Listen | SocketState::UdpBound => p.cyan,
                                        SocketState::SynSent | SocketState::SynRecv => p.amber,
                                        SocketState::Closed => p.text_dim,
                                        _ => p.text_muted,
                                    };
                                    ui.add_sized(
                                        [84.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(c.state.label())
                                                .font(mono(9.5))
                                                .color(scol),
                                        )
                                        .truncate(),
                                    );

                                    // Remote IP (click also selects row for Inspector)
                                    if ui
                                        .add_sized(
                                            [122.0, 20.0],
                                            egui::Label::new(
                                                egui::RichText::new(&c.remote_ip)
                                                    .font(mono(10.5))
                                                    .color(if c.is_local { p.text_muted } else { p.text }),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        )
                                        .clicked()
                                    {
                                        state.selected_key = Some(c.key.clone());
                                    }

                                    // Port + known service label
                                    let port_lbl = if c.remote_port == 0 {
                                        match c.service_name.as_deref() {
                                            Some(svc) => format!(":{} · {svc}", c.local_port),
                                            None => format!(":{}", c.local_port),
                                        }
                                    } else {
                                        match c.service_name.as_deref() {
                                            Some(svc) => format!("{} · {svc}", c.remote_port),
                                            None => c.remote_port.to_string(),
                                        }
                                    };
                                    ui.add_sized(
                                        [86.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(port_lbl)
                                                .font(mono(10.0))
                                                .color(if c.service_name.is_some() { p.text } else { p.text_muted }),
                                        )
                                        .truncate(),
                                    );

                                    // Domain / Provider + optional DoH/DoT/Direct-IP or reconnect tag
                                    let base_dom = match &c.remote_domain {
                                        Some(d) => d.clone(),
                                        None => c.provider.clone(),
                                    };
                                    let dom_txt = match c.dns_tag {
                                        Some(DnsSecurityTag::DoH) => format!("[DoH] {base_dom}"),
                                        Some(DnsSecurityTag::DoT) => format!("[DoT] {base_dom}"),
                                        Some(DnsSecurityTag::DirectIp) if c.seen_count >= 10 => {
                                            format!("[IP ×{}] {base_dom}", c.seen_count)
                                        }
                                        Some(DnsSecurityTag::DirectIp) => format!("[IP] {base_dom}"),
                                        None if c.seen_count >= 10 => {
                                            format!("{base_dom} ×{}", c.seen_count)
                                        }
                                        None => base_dom,
                                    };
                                    let dom_col = match c.dns_tag {
                                        Some(DnsSecurityTag::DoH | DnsSecurityTag::DoT) => p.amber,
                                        _ if c.remote_domain.is_some() => p.cyan,
                                        _ => p.text_muted,
                                    };
                                    let mut hover = format!(
                                        "Domain: {}\nProvider: {}\nSeen this session: ×{}",
                                        c.remote_domain.as_deref().unwrap_or("—"),
                                        c.provider,
                                        c.seen_count.max(1)
                                    );
                                    if c.remote_aliases.len() > 1 {
                                        hover.push_str(&format!(
                                            "\nAliases: {}",
                                            c.remote_aliases.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                                        ));
                                    }
                                    if let Some(tag) = c.dns_tag {
                                        hover.push_str(&format!("\n{}: {}", tag.short_label(), tag.description()));
                                    }
                                    if ui
                                        .add_sized(
                                            [176.0, 20.0],
                                            egui::Label::new(
                                                egui::RichText::new(&dom_txt)
                                                    .font(mono(10.0))
                                                    .color(dom_col),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_text(hover)
                                        .clicked()
                                    {
                                        state.selected_key = Some(c.key.clone());
                                    }

                                    // Live Rate
                                    let rate_txt = if c.tx_rate_bps + c.rx_rate_bps > 0.0 {
                                        format!(
                                            "{}/{}",
                                            format_rate_compact(c.tx_rate_bps),
                                            format_rate_compact(c.rx_rate_bps)
                                        )
                                    } else {
                                        "—".to_string()
                                    };
                                    ui.add_sized(
                                        [92.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(rate_txt)
                                                .font(mono(9.5))
                                                .color(if c.tx_rate_bps + c.rx_rate_bps > 1024.0 {
                                                    p.green
                                                } else {
                                                    p.text_dim
                                                }),
                                        ),
                                    );

                                    // Bytes Sent / Recv
                                    let s_txt = if c.has_byte_telemetry || c.bytes_sent > 0 {
                                        format_bytes(c.bytes_sent)
                                    } else {
                                        "—".to_string()
                                    };
                                    let r_txt = if c.has_byte_telemetry || c.bytes_recv > 0 {
                                        format_bytes(c.bytes_recv)
                                    } else {
                                        "—".to_string()
                                    };
                                    ui.add_sized(
                                        [66.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(s_txt).font(mono(9.5)).color(p.text_muted),
                                        ),
                                    );
                                    ui.add_sized(
                                        [66.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(r_txt).font(mono(9.5)).color(p.text_muted),
                                        ),
                                    );

                                    // RTT
                                    let rtt_txt = c
                                        .rtt_ms
                                        .map(|r| format!("{r:.0}ms"))
                                        .unwrap_or_else(|| "—".to_string());
                                    ui.add_sized(
                                        [44.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(rtt_txt)
                                                .font(mono(9.5))
                                                .color(match c.rtt_ms {
                                                    Some(r) if r > 150.0 => p.red,
                                                    Some(r) if r > 60.0 => p.amber,
                                                    Some(_) => p.green,
                                                    None => p.text_dim,
                                                }),
                                        ),
                                    );

                                    // Inline Quick Actions!
                                    if c.remote_port != 0 {
                                        let apath = if c.process_path.is_empty() {
                                            c.process_name.as_str()
                                        } else {
                                            c.process_path.as_str()
                                        };
                                        if is_blocked {
                                            badge_pill(ui, "BLOCKED", p.red);
                                            if let Some(rid) = c.matched_rule_id {
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            egui::RichText::new("Unblock")
                                                                .size(9.5)
                                                                .color(p.green),
                                                        )
                                                        .min_size(Vec2::new(48.0, 19.0)),
                                                    )
                                                    .clicked()
                                                {
                                                    hub.send(HubCommand::DeleteRule(rid));
                                                }
                                            }
                                        } else {
                                            let blk_fill = if p.is_light {
                                                p.red
                                            } else {
                                                Color32::from_rgb(184, 34, 48)
                                            };
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("Block")
                                                            .size(9.5)
                                                            .color(Color32::WHITE)
                                                            .strong(),
                                                    )
                                                    .fill(blk_fill)
                                                    .min_size(Vec2::new(40.0, 19.0)),
                                                )
                                                .on_hover_text(format!(
                                                    "Permanently block {} -> {}",
                                                    c.process_name, c.remote_ip
                                                ))
                                                .clicked()
                                            {
                                                let rule = AccessRule::new_app_ip(
                                                    hub.next_rule_id(),
                                                    apath,
                                                    &c.process_name,
                                                    &c.remote_ip,
                                                    RuleAction::Block,
                                                    RuleDirection::Both,
                                                    None,
                                                );
                                                hub.send(HubCommand::UpsertRule {
                                                    rule,
                                                    kill_existing,
                                                });
                                            }
                                            ui.scope(|ui| {
                                                ui.visuals_mut().widgets.inactive.weak_bg_fill =
                                                    p.card;
                                                ui.visuals_mut().button_frame = true;
                                                ui.menu_button(
                                                    egui::RichText::new("Temp ▼")
                                                        .font(mono(9.0))
                                                        .color(p.amber),
                                                    |ui| {
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "{} → {}",
                                                            c.process_name, c.remote_ip
                                                        ))
                                                        .font(mono(10.0)),
                                                    );
                                                    ui.separator();
                                                    for (lbl, secs) in [
                                                        ("1 minute", 60u64),
                                                        ("5 minutes", 300),
                                                        ("15 minutes", 900),
                                                        ("30 minutes", 1800),
                                                        ("1 hour", 3600),
                                                        ("4 hours", 14400),
                                                        ("24 hours", 86400),
                                                    ] {
                                                        if ui.button(format!("Block for {lbl}")).clicked() {
                                                            let rule = AccessRule::new_app_ip(
                                                                hub.next_rule_id(),
                                                                apath,
                                                                &c.process_name,
                                                                &c.remote_ip,
                                                                RuleAction::Block,
                                                                RuleDirection::Both,
                                                                Some(secs),
                                                            );
                                                            hub.send(HubCommand::UpsertRule {
                                                                rule,
                                                                kill_existing,
                                                            });
                                                            ui.close_menu();
                                                        }
                                                    }
                                                    ui.separator();
                                                    if ui.button("Custom Rule...").clicked() {
                                                        open_rule = Some(OpenRuleRequest {
                                                            process_path: apath.to_string(),
                                                            process_name: c.process_name.clone(),
                                                            remote_ip: Some(c.remote_ip.clone()),
                                                            remote_domain: c.remote_domain.clone(),
                                                            remote_port: Some(c.remote_port),
                                                        });
                                                        ui.close_menu();
                                                    }
                                                },
                                                );
                                            });
                                        }
                                        if c.protocol == ProtocolType::Tcp
                                            && c.state == SocketState::Established
                                            && elevated
                                            && ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("Kill")
                                                            .size(9.5)
                                                            .color(p.orange),
                                                    )
                                                    .min_size(Vec2::new(28.0, 19.0)),
                                                )
                                                .on_hover_text("Immediately close this TCP socket")
                                                .clicked()
                                        {
                                            hub.send(HubCommand::KillTcpConnection {
                                                local_ip: c.local_ip.clone(),
                                                local_port: c.local_port,
                                                remote_ip: c.remote_ip.clone(),
                                                remote_port: c.remote_port,
                                            });
                                        }
                                    }
                                });
                            });
                    }
                });
                });
        });

    open_rule
}

fn render_grouped_by_app(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[&LiveConnection],
    hub: &TelemetryHub,
    kill_existing: bool,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;
    let mut map: std::collections::BTreeMap<String, Vec<&LiveConnection>> =
        std::collections::BTreeMap::new();
    for &c in rows {
        map.entry(c.process_name.clone()).or_default().push(c);
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        for (app, conns) in map {
            let total_b: u64 = conns.iter().map(|c| c.bytes_sent + c.bytes_recv).sum();
            let unique_ips: std::collections::BTreeSet<&str> =
                conns.iter().map(|c| c.remote_ip.as_str()).collect();
            let exe = conns
                .iter()
                .find(|c| !c.process_path.is_empty())
                .map(|c| c.process_path.as_str())
                .unwrap_or(&app);
            let hdr = format!(
                "{app}   —   {} conn(s)   ·   {} unique IP(s)   ·   {}",
                conns.len(),
                unique_ips.len(),
                format_bytes(total_b)
            );
            egui::CollapsingHeader::new(egui::RichText::new(hdr).strong().size(12.0))
                .id_salt(("grp_app", &app))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(exe).font(mono(9.5)).color(p.text_muted));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            quick_block_row(ui, p, hub, exe, &app, None, kill_existing);
                            ui.label(egui::RichText::new("Block all IPs:").size(10.0).color(p.text_muted));
                        });
                    });
                    ui.separator();
                    for ip in unique_ips {
                        let ip_conns: Vec<&&LiveConnection> =
                            conns.iter().filter(|c| c.remote_ip == ip).collect();
                        let b: u64 = ip_conns.iter().map(|c| c.bytes_sent + c.bytes_recv).sum();
                        let dom = ip_conns.iter().find_map(|c| c.remote_domain.as_deref());
                        let prov = ip_conns.first().map(|c| c.provider.as_str()).unwrap_or("");
                        let blocked = ip_conns
                            .iter()
                            .any(|c| c.matched_rule_action == Some(RuleAction::Block));
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(ip)
                                    .font(mono(10.5))
                                    .color(if blocked { p.red } else { p.text }),
                            );
                            if let Some(d) = dom {
                                ui.label(egui::RichText::new(d).font(mono(10.0)).color(p.cyan));
                            }
                            ui.label(
                                egui::RichText::new(format!(
                                    "({prov}) · {}c · {}",
                                    ip_conns.len(),
                                    format_bytes(b)
                                ))
                                .font(mono(9.5))
                                .color(p.text_muted),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Rule...").clicked() {
                                    open_rule = Some(OpenRuleRequest {
                                        process_path: exe.to_string(),
                                        process_name: app.clone(),
                                        remote_ip: Some(ip.to_string()),
                                        remote_domain: dom.map(String::from),
                                        remote_port: ip_conns.first().map(|c| c.remote_port),
                                    });
                                }
                                quick_block_row(ui, p, hub, exe, &app, Some(ip), kill_existing);
                            });
                        });
                    }
                });
        }
    });
    open_rule
}

fn render_grouped_by_ip(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[&LiveConnection],
    hub: &TelemetryHub,
    kill_existing: bool,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;
    let mut map: std::collections::BTreeMap<String, Vec<&LiveConnection>> =
        std::collections::BTreeMap::new();
    for &c in rows {
        map.entry(c.remote_ip.clone()).or_default().push(c);
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        for (ip, conns) in map {
            let dom = conns.iter().find_map(|c| c.remote_domain.as_deref());
            let prov = conns.first().map(|c| c.provider.as_str()).unwrap_or("");
            let total_b: u64 = conns.iter().map(|c| c.bytes_sent + c.bytes_recv).sum();
            let apps: std::collections::BTreeSet<&str> =
                conns.iter().map(|c| c.process_name.as_str()).collect();
            let hdr = format!(
                "{ip}  {}  ({prov})   —   {} app(s)   ·   {} conn(s)   ·   {}",
                dom.map(|d| format!("[{d}]")).unwrap_or_default(),
                apps.len(),
                conns.len(),
                format_bytes(total_b)
            );
            egui::CollapsingHeader::new(egui::RichText::new(hdr).font(mono(11.0)))
                .id_salt(("grp_ip", &ip))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Block globally (all apps):").size(10.5).color(p.text_muted));
                        quick_block_row(ui, p, hub, "*", "*", Some(&ip), kill_existing);
                    });
                    ui.separator();
                    for app in apps {
                        let exe = conns
                            .iter()
                            .find(|c| c.process_name == app && !c.process_path.is_empty())
                            .map(|c| c.process_path.as_str())
                            .unwrap_or(app);
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(app).strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Rule...").clicked() {
                                    open_rule = Some(OpenRuleRequest {
                                        process_path: exe.to_string(),
                                        process_name: app.to_string(),
                                        remote_ip: Some(ip.clone()),
                                        remote_domain: dom.map(String::from),
                                        remote_port: None,
                                    });
                                }
                                quick_block_row(ui, p, hub, exe, app, Some(&ip), kill_existing);
                            });
                        });
                    }
                });
        }
    });
    open_rule
}

fn render_dns_cache_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.dns_search)
                .hint_text("Search domain, alias, IP, provider...")
                .desired_width(250.0),
        );
        ui.selectable_value(&mut state.dns_show_log, false, format!("Cache ({})", snap.dns_entries.len()));
        ui.selectable_value(
            &mut state.dns_show_log,
            true,
            format!("Observation Log ({})", snap.dns_observations.len()),
        );
        if ui.small_button("Export CSV").clicked() {
            match export_dns_csv(&snap.dns_entries) {
                Ok(path) => state.status_msg = Some(format!("DNS CSV saved: {path}")),
                Err(e) => state.status_msg = Some(format!("DNS export failed: {e}")),
            }
        }
        if ui.small_button("Clear Cache").clicked() {
            hub.send(HubCommand::ClearDnsCache);
        }
        ui.label(
            egui::RichText::new(if snap.elevated {
                "OS DNS cache + reverse PTR"
            } else {
                "Reverse PTR + hosts file (Elevate for full Windows 11 DNS client cache)"
            })
            .size(11.0)
            .color(if snap.elevated { p.text_dim } else { p.amber }),
        );
    });
    ui.add_space(6.0);

    let terms: Vec<String> = state
        .dns_search
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();

    if state.dns_show_log {
        let obs_list: Vec<_> = snap
            .dns_observations
            .iter()
            .filter(|o| {
                terms.iter().all(|q| {
                    o.domain.to_lowercase().contains(q)
                        || o.ip.to_lowercase().contains(q)
                        || o.provider.to_lowercase().contains(q)
                        || o.record_type.to_lowercase().contains(q)
                })
            })
            .collect();
        p.card_frame_compact().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(ui.available_height().max(240.0))
                .show_rows(ui, 24.0, obs_list.len(), |ui, range| {
                    for i in range {
                        let o = obs_list[i];
                        ui.horizontal(|ui| {
                            ui.add_sized([68.0, 20.0], egui::Label::new(egui::RichText::new(format_time_hms(o.timestamp_ms)).font(mono(9.5)).color(p.text_dim)));
                            badge_pill(ui, o.record_type, p.purple);
                            ui.add_sized([250.0, 20.0], egui::Label::new(egui::RichText::new(&o.domain).font(mono(10.5)).color(p.cyan)).truncate());
                            ui.add_sized([150.0, 20.0], egui::Label::new(egui::RichText::new(&o.ip).font(mono(10.5))));
                            ui.label(egui::RichText::new(&o.provider).size(10.5).color(p.text_muted));
                        });
                    }
                });
        });
        return open_rule;
    }

    let list: Vec<_> = snap
        .dns_entries
        .iter()
        .filter(|e| {
            terms.iter().all(|q| {
                e.primary_domain.to_lowercase().contains(q)
                    || e.all_domains.iter().any(|a| a.to_lowercase().contains(q))
                    || e.ip.to_lowercase().contains(q)
                    || e.provider.to_lowercase().contains(q)
                    || e.record_type.to_lowercase().contains(q)
            })
        })
        .collect();

    p.card_frame_compact().show(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height(ui.available_height().max(240.0))
            .show_rows(ui, 24.0, list.len(), |ui, range| {
                for i in range {
                    let e = list[i];
                    ui.horizontal(|ui| {
                        let alias_cnt = e.all_domains.len().saturating_sub(1);
                        let dom_lbl = if alias_cnt > 0 {
                            format!("{} (+{alias_cnt})", e.primary_domain)
                        } else {
                            e.primary_domain.clone()
                        };
                        let resp = ui.add_sized(
                            [260.0, 20.0],
                            egui::Label::new(
                                egui::RichText::new(dom_lbl)
                                    .font(mono(10.5))
                                    .color(p.cyan),
                            )
                            .truncate(),
                        );
                        if alias_cnt > 0 {
                            resp.on_hover_text(format!("All names / CNAMEs:\n{}", e.all_domains.join("\n")));
                        }
                        ui.add_sized(
                            [146.0, 20.0],
                            egui::Label::new(egui::RichText::new(&e.ip).font(mono(10.5))),
                        );
                        ui.add_sized(
                            [42.0, 20.0],
                            egui::Label::new(egui::RichText::new(e.record_type).font(mono(9.5)).color(p.purple)),
                        );
                        let ttl_txt = e
                            .ttl_secs
                            .map(|t| format!("{t}s"))
                            .unwrap_or_else(|| "—".to_string());
                        ui.add_sized(
                            [48.0, 20.0],
                            egui::Label::new(egui::RichText::new(ttl_txt).font(mono(9.5)).color(p.text_dim)),
                        );
                        ui.add_sized(
                            [120.0, 20.0],
                            egui::Label::new(
                                egui::RichText::new(&e.provider)
                                    .size(11.0)
                                    .color(p.text_muted),
                            )
                            .truncate(),
                        );
                        badge_pill(ui, e.source, p.accent);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Rule...").clicked() {
                                open_rule = Some(OpenRuleRequest {
                                    process_path: "*".to_string(),
                                    process_name: "*".to_string(),
                                    remote_ip: Some(e.ip.clone()),
                                    remote_domain: Some(e.primary_domain.clone()),
                                    remote_port: None,
                                });
                            }
                            quick_block_row(ui, p, hub, "*", "*", Some(&e.ip), kill_existing);
                        });
                    });
                }
            });
    });
    open_rule
}

fn render_domain_trie_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut ConnectionsViewState,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;
    p.card_frame().show(ui, |ui| {
        ui.label(
            egui::RichText::new("Domain Pattern Matcher")
                .strong()
                .size(14.0),
        );
        ui.label(
            egui::RichText::new(
                "Test exact (=api.example.com), suffix (example.com), strict subdomain wildcard (*.telemetry.io), or regex (/ads\\..+/i).",
            )
            .size(11.5)
            .color(p.text_muted),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let add_resp = ui.add(
                egui::TextEdit::singleline(&mut state.trie_input)
                    .hint_text("e.g. =api.foo.com  |  tracker.io  |  *.ads.net  |  /^metrics\\./i")
                    .desired_width(360.0),
            );
            let submit_add = ui.button("+ Add Pattern").clicked()
                || (add_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if submit_add && !state.trie_input.trim().is_empty() {
                let pat = state.trie_input.trim().to_string();
                match add_pattern_to_indexes(&pat, &mut state.trie_set, &mut state.regex_index) {
                    Ok(()) => {
                        if !state.trie_entries.iter().any(|e| e.eq_ignore_ascii_case(&pat)) {
                            state.trie_entries.push(pat);
                        }
                        state.trie_input.clear();
                        state.trie_error = None;
                    }
                    Err(err) => {
                        state.trie_error = Some(err);
                    }
                }
            }
            if !state.trie_entries.is_empty() && ui.button("Clear All").clicked() {
                state.trie_entries.clear();
                rebuild_trie_indexes(state);
                state.trie_result = None;
                state.trie_error = None;
            }
        });
        if let Some(ref err) = state.trie_error {
            ui.add_space(3.0);
            ui.label(egui::RichText::new(err).font(mono(10.5)).color(p.red));
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Test domain:");
            let test_resp = ui.add(
                egui::TextEdit::singleline(&mut state.trie_test_domain).desired_width(260.0),
            );
            let run_match = ui.button("Match").clicked()
                || (test_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if run_match {
                let d = state.trie_test_domain.trim();
                if let Some(m) = state.trie_set.check_block(d) {
                    state.trie_result = Some(format!("MATCH (SuffixTrie): '{m}'"));
                } else if let Some(m) = state.regex_index.matches(d) {
                    state.trie_result = Some(format!("MATCH (RegexIndex): '{m}'"));
                } else {
                    state.trie_result = Some("NO MATCH (Allowed)".to_string());
                }
            }
            if ui.button("Create Domain Block Rule...").clicked() {
                open_rule = Some(OpenRuleRequest {
                    process_path: "*".to_string(),
                    process_name: "*".to_string(),
                    remote_ip: None,
                    remote_domain: Some(state.trie_test_domain.trim().to_string()),
                    remote_port: None,
                });
            }
        });
        if let Some(ref res) = state.trie_result {
            let col = if res.starts_with("MATCH") { p.red } else { p.green };
            ui.add_space(4.0);
            ui.label(egui::RichText::new(res).font(mono(11.5)).color(col));
        }
        let (ex, suf, wc) = state.trie_set.stats();
        let rstats = state.regex_index.stats();
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            badge_pill(ui, &format!("Exact: {ex}"), p.accent);
            badge_pill(ui, &format!("Suffix: {suf}"), p.cyan);
            badge_pill(ui, &format!("Wildcard: {wc}"), p.purple);
            badge_pill(ui, &format!("Regex: {}", rstats.total_rules), p.amber);
            if rstats.fallback_rules > 0 {
                badge_pill(ui, &format!("Fallback: {}", rstats.fallback_rules), p.text_muted);
            }
        });
        if let Some(ref warn) = rstats.warning {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(warn).size(10.5).color(p.amber));
        }
        ui.separator();
        let mut remove_idx: Option<usize> = None;
        egui::ScrollArea::vertical()
            .id_salt("domain_trie_entries")
            .max_height(260.0)
            .show(ui, |ui| {
                if state.trie_entries.is_empty() {
                    ui.label(
                        egui::RichText::new("No patterns loaded.")
                            .size(11.0)
                            .color(p.text_dim),
                    );
                }
                for (i, pat) in state.trie_entries.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let kind = if pat.starts_with('/') {
                            ("REGEX", p.amber)
                        } else if pat.starts_with('=') {
                            ("EXACT", p.accent)
                        } else if pat.starts_with("*.") {
                            ("WILD", p.purple)
                        } else {
                            ("SUFFIX", p.cyan)
                        };
                        badge_pill(ui, kind.0, kind.1);
                        ui.label(egui::RichText::new(pat).font(mono(10.5)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("×")
                                .on_hover_text("Remove pattern")
                                .clicked()
                            {
                                remove_idx = Some(i);
                            }
                        });
                    });
                }
            });
        if let Some(i) = remove_idx {
            state.trie_entries.remove(i);
            rebuild_trie_indexes(state);
        }
    });
    open_rule
}

fn sort_hdr(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut ConnectionsViewState,
    col: ConnSortCol,
    label: &str,
    width: f32,
) {
    let active = state.sort_col == col;
    let text = if active {
        format!("{label} {}", if state.sort_asc { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    let resp = ui.add_sized(
        [width, 18.0],
        egui::Button::new(
            egui::RichText::new(text)
                .font(mono(10.0))
                .color(if active { p.accent } else { p.text_muted }),
        )
        .frame(false),
    );
    if resp.clicked() {
        if active {
            state.sort_asc = !state.sort_asc;
        } else {
            state.sort_col = col;
            state.sort_asc = matches!(col, ConnSortCol::App | ConnSortCol::RemoteIp | ConnSortCol::Domain);
        }
    }
}

fn export_connections_csv(conns: &[LiveConnection]) -> std::io::Result<String> {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(format!(
        "rustytrace_connections_{}.csv",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    let mut out = String::from(
        "pid,process_name,process_path,protocol,ip_version,direction,state,local_ip,local_port,remote_ip,remote_port,service,domain,provider,dns_tag,seen_count,bytes_sent,bytes_recv,tx_bps,rx_bps,rtt_ms,rule_action\n",
    );
    for c in conns {
        let dom = c.remote_domain.as_deref().unwrap_or("");
        let svc = c.service_name.as_deref().unwrap_or("");
        let dtag = c.dns_tag.map(DnsSecurityTag::short_label).unwrap_or("");
        let rtt = c.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_default();
        let act = c
            .matched_rule_action
            .map(|a| a.to_string())
            .unwrap_or_else(|| "ALLOW".to_string());
        out.push_str(&format!(
            "{},\"{}\",\"{}\",{},{},{},{},{},{},{},{},\"{}\",\"{}\",\"{}\",\"{}\",{},{},{},{:.1},{:.1},{},{}\n",
            c.pid,
            c.process_name.replace('"', "\"\""),
            c.process_path.replace('"', "\"\""),
            c.protocol,
            c.ip_version,
            c.direction,
            c.state.label(),
            c.local_ip,
            c.local_port,
            c.remote_ip,
            c.remote_port,
            svc.replace('"', "\"\""),
            dom.replace('"', "\"\""),
            c.provider.replace('"', "\"\""),
            dtag,
            c.seen_count,
            c.bytes_sent,
            c.bytes_recv,
            c.tx_rate_bps,
            c.rx_rate_bps,
            rtt,
            act
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}

fn export_dns_csv(entries: &[crate::dns_cache::DnsCacheEntry]) -> std::io::Result<String> {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(format!(
        "rustytrace_dns_cache_{}.csv",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    let mut out = String::from("primary_domain,ip,record_type,ttl_secs,provider,source,all_aliases\n");
    for e in entries {
        let ttl = e.ttl_secs.map(|t| t.to_string()).unwrap_or_default();
        let aliases = e.all_domains.join("; ");
        out.push_str(&format!(
            "\"{}\",{},{},{},\"{}\",\"{}\",\"{}\"\n",
            e.primary_domain.replace('"', "\"\""),
            e.ip,
            e.record_type,
            ttl,
            e.provider.replace('"', "\"\""),
            e.source,
            aliases.replace('"', "\"\""),
        ));
    }
    std::fs::write(&path, out)?;
    Ok(path.display().to_string())
}

#[allow(clippy::too_many_arguments)]
fn render_connection_inspector(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &LiveConnection,
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    elevated: bool,
    width: f32,
    height: f32,
    actions: &mut ConnectionsViewAction,
) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, height),
        egui::Layout::top_down(egui::Align::LEFT),
        |ui| {
        p.card_frame_compact().show(ui, |ui| {
            ui.set_width((width - 14.0).max(200.0));
            ui.set_min_height((height - 14.0).max(200.0));
            egui::ScrollArea::vertical()
                .max_height((height - 16.0).max(180.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Connection Inspector")
                                .strong()
                                .size(12.5)
                                .color(p.accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").on_hover_text("Close inspector").clicked() {
                                state.selected_key = None;
                            }
                        });
                    });
                    ui.separator();

                    let dir_col = if c.direction == Direction::Inbound { p.amber } else { p.cyan };
                    ui.horizontal_wrapped(|ui| {
                        badge_pill(
                            ui,
                            if c.direction == Direction::Inbound { "↓ INBOUND" } else { "↑ OUTBOUND" },
                            dir_col,
                        );
                        badge_pill(ui, c.state.label(), if c.active { p.green } else { p.text_dim });
                        if let Some(tag) = c.dns_tag {
                            badge_pill(ui, tag.short_label(), p.amber).on_hover_text(tag.description());
                        }
                        if c.seen_count >= 2 {
                            badge_pill(
                                ui,
                                &format!("×{} seen", c.seen_count),
                                if c.seen_count >= 10 { p.amber } else { p.accent },
                            );
                        }
                    });
                    ui.add_space(6.0);

                    let copy_row = |ui: &mut egui::Ui, label: &str, val: &str| {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [62.0, 16.0],
                                egui::Label::new(egui::RichText::new(label).font(mono(9.2)).color(p.text_dim)),
                            );
                            let resp = ui.add(
                                egui::Label::new(egui::RichText::new(val).font(mono(9.8)).color(p.text))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            if resp.on_hover_text(format!("{val}\nClick to copy")).clicked() {
                                ui.ctx().copy_text(val.to_string());
                            }
                        });
                    };

                    copy_row(ui, "Process", &format!("{} (PID {})", c.process_name, c.pid));
                    if !c.process_path.is_empty() {
                        copy_row(ui, "Path", &c.process_path);
                    }
                    copy_row(ui, "Local", &format!("{}:{}", c.local_ip, c.local_port));
                    copy_row(ui, "Remote", &format!("{}:{}", c.remote_ip, c.remote_port));
                    if let Some(ref svc) = c.service_name {
                        copy_row(ui, "Service", &format!("{svc} ({})", c.protocol));
                    } else {
                        copy_row(ui, "Proto", &format!("{} (IPv{})", c.protocol, c.ip_version));
                    }
                    if let Some(ref dom) = c.remote_domain {
                        copy_row(ui, "Domain", dom);
                    }
                    copy_row(ui, "Provider", &c.provider);
                    copy_row(ui, "Crypto", &c.encryption.to_string());
                    copy_row(
                        ui,
                        "Traffic",
                        &format!("↑{} / ↓{}", format_bytes(c.bytes_sent), format_bytes(c.bytes_recv)),
                    );
                    if let Some(rtt) = c.rtt_ms {
                        copy_row(ui, "RTT", &format!("{rtt:.1} ms"));
                    }
                    copy_row(
                        ui,
                        "Seen",
                        &format!("{} → {}", format_time_hms(c.first_seen_ms), format_time_hms(c.last_seen_ms)),
                    );

                    if c.remote_aliases.len() > 1 {
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(format!("DNS Aliases ({})", c.remote_aliases.len()))
                                .font(mono(9.5))
                                .color(p.text_muted),
                        );
                        for alias in c.remote_aliases.iter().take(6) {
                            if ui
                                .add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("  {alias}"))
                                            .font(mono(9.2))
                                            .color(p.cyan),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_text("Click to copy")
                                .clicked()
                            {
                                ui.ctx().copy_text(alias.clone());
                            }
                        }
                    }

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Go to Process").clicked() {
                            actions.goto_process_pid = Some(c.pid);
                        }
                        if let Some(rid) = c.matched_rule_id {
                            if ui.small_button(format!("Rule #{rid}")).clicked() {
                                actions.goto_rule_id = Some(rid);
                            }
                        }
                        if !c.is_local && c.remote_port != 0 {
                            let url = format!("https://ipinfo.io/{}", c.remote_ip);
                            ui.hyperlink_to(
                                egui::RichText::new("ipinfo.io ↗").font(mono(10.0)),
                                url,
                            )
                                .on_hover_text("Open IP lookup in your browser (manual click only)");
                        }
                    });

                    if c.remote_port != 0 {
                        ui.add_space(6.0);
                        ui.separator();
                        let apath = if c.process_path.is_empty() {
                            c.process_name.as_str()
                        } else {
                            c.process_path.as_str()
                        };
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button("Block App+IP").clicked() {
                                let rule = AccessRule::new_app_ip(
                                    hub.next_rule_id(),
                                    apath,
                                    &c.process_name,
                                    &c.remote_ip,
                                    RuleAction::Block,
                                    RuleDirection::Both,
                                    None,
                                );
                                hub.send(HubCommand::UpsertRule { rule, kill_existing });
                            }
                            if ui.small_button("Temp 15m").clicked() {
                                let rule = AccessRule::new_app_ip(
                                    hub.next_rule_id(),
                                    apath,
                                    &c.process_name,
                                    &c.remote_ip,
                                    RuleAction::Block,
                                    RuleDirection::Both,
                                    Some(900),
                                );
                                hub.send(HubCommand::UpsertRule { rule, kill_existing });
                            }
                            if ui.small_button("Custom Rule…").clicked() {
                                actions.open_rule = Some(OpenRuleRequest {
                                    process_path: apath.to_string(),
                                    process_name: c.process_name.clone(),
                                    remote_ip: Some(c.remote_ip.clone()),
                                    remote_domain: c.remote_domain.clone(),
                                    remote_port: Some(c.remote_port),
                                });
                            }
                            if elevated && c.protocol == ProtocolType::Tcp && c.active {
                                if ui.small_button("Kill Socket").clicked() {
                                    hub.send(HubCommand::KillTcpConnection {
                                        local_ip: c.local_ip.clone(),
                                        local_port: c.local_port,
                                        remote_ip: c.remote_ip.clone(),
                                        remote_port: c.remote_port,
                                    });
                                }
                            }
                        });

                        // On-demand native traceroute section
                        if !c.is_local {
                            ui.add_space(8.0);
                            ui.separator();
                            let trace_snap = hub.traceroute.cached_for(&c.remote_ip);
                            let running_this = trace_snap.as_ref().is_some_and(|t| t.running);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Traceroute")
                                        .strong()
                                        .size(11.0)
                                        .color(p.text_muted),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if running_this {
                                        if ui.small_button("Stop").clicked() {
                                            hub.traceroute.cancel();
                                        }
                                        ui.spinner();
                                    } else if ui
                                        .small_button(if trace_snap.is_some() { "Re-run" } else { "Trace Route" })
                                        .on_hover_text("Run native system traceroute (user-triggered)")
                                        .clicked()
                                    {
                                        hub.traceroute.start(&c.remote_ip);
                                    }
                                });
                            });
                            if let Some(ts) = trace_snap {
                                if let Some(ref err) = ts.error {
                                    ui.label(egui::RichText::new(err).font(mono(9.2)).color(p.red));
                                } else if ts.hops.is_empty() && ts.running {
                                    ui.label(
                                        egui::RichText::new("Probing hops…")
                                            .font(mono(9.2))
                                            .color(p.text_dim),
                                    );
                                } else {
                                    ui.add_space(3.0);
                                    for h in &ts.hops {
                                        let rtt_s = h
                                            .rtt_ms
                                            .map(|r| {
                                                if r < 1.0 {
                                                    "<1ms".to_string()
                                                } else {
                                                    format!("{r:.0}ms")
                                                }
                                            })
                                            .unwrap_or_else(|| "*".to_string());
                                        let label = match (&h.ip, &h.hostname) {
                                            (Some(ip), Some(host)) => format!("{ip} ({host})"),
                                            (Some(ip), None) => format!("{ip} · {}", h.provider),
                                            (None, _) => "* (timeout)".to_string(),
                                        };
                                        ui.horizontal(|ui| {
                                            ui.add_sized(
                                                [20.0, 15.0],
                                                egui::Label::new(
                                                    egui::RichText::new(format!("{:>2}", h.hop))
                                                        .font(mono(8.8))
                                                        .color(p.text_dim),
                                                ),
                                            );
                                            ui.add_sized(
                                                [40.0, 15.0],
                                                egui::Label::new(
                                                    egui::RichText::new(rtt_s)
                                                        .font(mono(8.8))
                                                        .color(if h.timed_out { p.text_dim } else { p.green }),
                                                ),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(label)
                                                        .font(mono(8.8))
                                                        .color(if h.timed_out { p.text_dim } else { p.text }),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    }
                                }
                            }
                        }
                    }
                });
        });
    });
}

fn save_rtrace_snapshot(conns: &[LiveConnection]) -> Result<String, String> {
    let path = TraceFile::default_save_path();
    let mut tf = TraceFile::new("Live RustyTrace capture");
    let flows: Vec<crate::core::NetworkFlow> = conns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut nf = crate::core::NetworkFlow::new(
                i as u64,
                &c.process_name,
                c.protocol,
                &c.local_ip,
                c.local_port,
                &c.remote_ip,
                c.remote_port,
            );
            nf.process_pid = c.pid;
            nf.process_path = c.process_path.clone();
            nf.encryption_type = c.encryption;
            nf.direction = c.direction.to_string();
            nf.metrics.bytes_sent = c.bytes_sent;
            nf.metrics.bytes_received = c.bytes_recv;
            nf.metrics.local_port = c.local_port;
            nf.metrics.remote_port = c.remote_port;
            nf.metrics.protocol = c.protocol;
            nf
        })
        .collect();
    tf.add_flows(flows);
    tf.save(&path).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}
