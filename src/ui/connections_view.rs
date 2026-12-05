//! Live Network Connections view + Grouping (Flat / By App / By IP) + Web/DNS Cache & Domain Trie tools.
use crate::core::rule_engine::AccessRule;
use crate::platform::{LiveConnection, SocketState};
use crate::suffix_trie::{DomainSuffixTrieSet, RegexIndex};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::trace_file::TraceFile;
use crate::types::{ProtocolType, RuleAction, RuleDirection};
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

pub struct ConnectionsViewState {
    pub sub_tab: ConnSubTab,
    pub group_mode: ConnGroupMode,
    pub search: String,
    pub active_only: bool,
    pub show_listening: bool,
    pub show_loopback: bool,
    pub proto_filter: Option<ProtocolType>,
    pub blocked_only: bool,
    pub sort_col: ConnSortCol,
    pub sort_asc: bool,
    pub selected_key: Option<String>,
    pub dns_search: String,
    pub status_msg: Option<String>,
    // Interactive DomainSuffixTrie + RegexIndex tester (preserves freak288 PyGuardDNS feature!)
    pub trie_input: String,
    pub trie_test_domain: String,
    pub trie_entries: Vec<String>,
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
            add_pattern_to_indexes(d, &mut trie_set, &mut regex_index);
        }
        Self {
            sub_tab: ConnSubTab::Connections,
            group_mode: ConnGroupMode::Flat,
            search: String::new(),
            active_only: true,
            show_listening: false,
            show_loopback: false,
            proto_filter: None,
            blocked_only: false,
            sort_col: ConnSortCol::Rate,
            sort_asc: false,
            selected_key: None,
            dns_search: String::new(),
            status_msg: None,
            trie_input: String::new(),
            trie_test_domain: "ads.doubleclick.net".to_string(),
            trie_entries: defaults,
            trie_result: None,
            trie_set,
            regex_index,
        }
    }
}

fn add_pattern_to_indexes(raw: &str, trie: &mut DomainSuffixTrieSet, re: &mut RegexIndex) {
    let t = raw.trim();
    if t.starts_with('/') && t.ends_with('/') && t.len() > 2 {
        re.add(t);
    } else if t.starts_with("*.") {
        trie.add_wildcard(t);
    } else if !t.is_empty() {
        trie.add_suffix(t);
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
) -> Option<OpenRuleRequest> {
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
            ui.selectable_value(&mut state.sub_tab, ConnSubTab::DomainTrie, "Domain Trie / Regex");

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
                if ui.small_button("Clear Closed").clicked() {
                    hub.send(HubCommand::ClearClosedConnections);
                }
            });
        });
        if let Some(ref msg) = state.status_msg {
            ui.label(egui::RichText::new(msg).font(mono(10.0)).color(p.green));
        }
    });

    if let Some(tf) = loaded_trace {
        ui.add_space(4.0);
        egui::Frame::none()
            .fill(with_alpha(p.amber, if p.is_light { 20 } else { 28 }))
            .stroke(Stroke::new(1.0_f32, p.amber))
            .rounding(5.0)
            .inner_margin(6.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Loaded trace file: {} flows from {} ({})",
                        tf.metadata.flow_count, tf.metadata.hostname, tf.metadata.created_at
                    ))
                    .size(11.0)
                    .color(p.text),
                );
            });
    }

    ui.add_space(6.0);

    let open_rule = match state.sub_tab {
        ConnSubTab::Connections => {
            render_connections_tab(ui, p, snap, hub, state, kill_existing, false)
        }
        ConnSubTab::WebTraffic => {
            render_connections_tab(ui, p, snap, hub, state, kill_existing, true)
        }
        ConnSubTab::DnsCache => {
            render_dns_cache_tab(ui, p, snap, hub, state, kill_existing)
        }
        ConnSubTab::DomainTrie => {
            render_domain_trie_tab(ui, p, state)
        }
    };

    open_rule
}

fn render_connections_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    web_only: bool,
) -> Option<OpenRuleRequest> {
    // Filter row
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Search app, PID, IP, domain, provider, port...")
                .desired_width(250.0),
        );
        if !state.search.is_empty() && ui.small_button("×").clicked() {
            state.search.clear();
        }
        ui.separator();
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::Flat, "Flat");
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::ByApp, "By App");
        ui.selectable_value(&mut state.group_mode, ConnGroupMode::ByIp, "By IP");
        ui.separator();
        ui.checkbox(&mut state.active_only, "Active only");
        if !web_only {
            ui.checkbox(&mut state.show_listening, "Listening");
        }
        ui.checkbox(&mut state.show_loopback, "Loopback");
        ui.checkbox(&mut state.blocked_only, "Blocked");
        ui.separator();
        ui.selectable_value(&mut state.proto_filter, None, "All");
        ui.selectable_value(&mut state.proto_filter, Some(ProtocolType::Tcp), "TCP");
        ui.selectable_value(&mut state.proto_filter, Some(ProtocolType::Udp), "UDP");
    });

    ui.add_space(4.0);

    let q = state.search.trim().to_lowercase();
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
            if state.blocked_only && c.matched_rule_action != Some(RuleAction::Block) {
                return false;
            }
            if !q.is_empty() {
                let hit = c.process_name.to_lowercase().contains(&q)
                    || c.process_path.to_lowercase().contains(&q)
                    || c.pid.to_string().contains(&q)
                    || c.remote_ip.to_lowercase().contains(&q)
                    || c.local_ip.to_lowercase().contains(&q)
                    || c.remote_port.to_string().contains(&q)
                    || c.local_port.to_string().contains(&q)
                    || c.provider.to_lowercase().contains(&q)
                    || c.remote_domain
                        .as_deref()
                        .map(|d| d.to_lowercase().contains(&q))
                        .unwrap_or(false);
                if !hit {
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

    ui.label(
        egui::RichText::new(format!(
            "Showing {} connection(s)  ·  Mode: {}",
            filtered.len(),
            snap.net_mode_label
        ))
        .font(mono(10.0))
        .color(p.text_dim),
    );
    ui.add_space(2.0);

    match state.group_mode {
        ConnGroupMode::Flat => {
            render_flat_table(ui, p, &filtered, hub, state, kill_existing, snap.elevated)
        }
        ConnGroupMode::ByApp => {
            render_grouped_by_app(ui, p, &filtered, hub, kill_existing)
        }
        ConnGroupMode::ByIp => {
            render_grouped_by_ip(ui, p, &filtered, hub, kill_existing)
        }
    }
}

fn render_flat_table(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    rows: &[&LiveConnection],
    hub: &TelemetryHub,
    state: &mut ConnectionsViewState,
    kill_existing: bool,
    elevated: bool,
) -> Option<OpenRuleRequest> {
    let mut open_rule = None;

    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            // Sticky table header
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
                        sort_hdr(ui, p, state, ConnSortCol::Port, "Port", 46.0);
                        sort_hdr(ui, p, state, ConnSortCol::Domain, "Domain / Provider", 180.0);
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
            let scroll_h = ui.available_height().max(220.0);
            egui::ScrollArea::both()
                .max_height(scroll_h)
                .auto_shrink([false, false])
                .show_rows(ui, row_h, rows.len(), |ui, range| {
                    for idx in range {
                        let c = rows[idx];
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

                                    // App + PID
                                    let app_lbl = format!("{} ({})", c.process_name, c.pid);
                                    if ui
                                        .add_sized(
                                            [140.0, 20.0],
                                            egui::Label::new(
                                                egui::RichText::new(app_lbl)
                                                    .size(11.0)
                                                    .color(if is_blocked { p.red } else { p.text }),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_text(format!(
                                            "{}\nLocal: {}:{}\nFirst seen: {}\nEncryption: {}",
                                            c.process_path,
                                            c.local_ip,
                                            c.local_port,
                                            format_time_hms(c.first_seen_ms),
                                            c.encryption
                                        ))
                                        .clicked()
                                    {
                                        state.selected_key = Some(c.key.clone());
                                    }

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

                                    // Remote IP
                                    ui.add_sized(
                                        [122.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(&c.remote_ip)
                                                .font(mono(10.5))
                                                .color(if c.is_local { p.text_muted } else { p.text }),
                                        )
                                        .truncate(),
                                    );

                                    // Port
                                    ui.add_sized(
                                        [46.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(if c.remote_port == 0 {
                                                format!(":{}", c.local_port)
                                            } else {
                                                c.remote_port.to_string()
                                            })
                                            .font(mono(10.5))
                                            .color(p.text_muted),
                                        ),
                                    );

                                    // Domain / Provider
                                    let dom_txt = match &c.remote_domain {
                                        Some(d) => d.clone(),
                                        None => c.provider.clone(),
                                    };
                                    ui.add_sized(
                                        [180.0, 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(&dom_txt)
                                                .font(mono(10.0))
                                                .color(if c.remote_domain.is_some() {
                                                    p.cyan
                                                } else {
                                                    p.text_muted
                                                }),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(format!(
                                        "Domain: {}\nProvider: {}",
                                        c.remote_domain.as_deref().unwrap_or("—"),
                                        c.provider
                                    ));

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
                                                    egui::RichText::new("Temp v")
                                                        .size(9.5)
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
                .hint_text("Search domain, IP, provider...")
                .desired_width(260.0),
        );
        if ui.button("Clear Cache").clicked() {
            hub.send(HubCommand::ClearDnsCache);
        }
        ui.label(
            egui::RichText::new(if snap.elevated {
                "OS DNS Cache + Reverse PTR (NetWatch-Map inspired)"
            } else {
                "Reverse PTR + hosts file (Elevate for full Windows 11 DNS client cache)"
            })
            .size(11.0)
            .color(if snap.elevated { p.text_dim } else { p.amber }),
        );
    });
    ui.add_space(6.0);

    let q = state.dns_search.trim().to_lowercase();
    let list: Vec<_> = snap
        .dns_entries
        .iter()
        .filter(|e| {
            q.is_empty()
                || e.primary_domain.to_lowercase().contains(&q)
                || e.ip.to_lowercase().contains(&q)
                || e.provider.to_lowercase().contains(&q)
        })
        .collect();

    p.card_frame_compact().show(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height(ui.available_height().max(240.0))
            .show_rows(ui, 24.0, list.len(), |ui, range| {
                for i in range {
                    let e = list[i];
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [250.0, 20.0],
                            egui::Label::new(
                                egui::RichText::new(&e.primary_domain)
                                    .font(mono(10.5))
                                    .color(p.cyan),
                            )
                            .truncate(),
                        );
                        ui.add_sized(
                            [150.0, 20.0],
                            egui::Label::new(egui::RichText::new(&e.ip).font(mono(10.5))),
                        );
                        ui.add_sized(
                            [130.0, 20.0],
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
            egui::RichText::new("DomainSuffixTrie + RegexIndex (O(k) Matcher)")
                .strong()
                .size(14.0),
        );
        ui.label(
            egui::RichText::new(
                "Add suffix rules (`example.com`), wildcards (`*.telemetry.io`), or regex (`/ads\\..+/`). Inspired by PyGuardDNS by freak288.",
            )
            .size(11.5)
            .color(p.text_muted),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.trie_input)
                    .hint_text("e.g. tracker.io  or  *.ads.net  or  /^metrics\\./")
                    .desired_width(300.0),
            );
            if ui.button("+ Add Pattern").clicked() && !state.trie_input.trim().is_empty() {
                let pat = state.trie_input.trim().to_string();
                add_pattern_to_indexes(&pat, &mut state.trie_set, &mut state.regex_index);
                state.trie_entries.push(pat);
                state.trie_input.clear();
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Test domain:");
            ui.add(
                egui::TextEdit::singleline(&mut state.trie_test_domain).desired_width(260.0),
            );
            if ui.button("Match").clicked() {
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
        ui.horizontal(|ui| {
            badge_pill(ui, &format!("Exact: {ex}"), p.accent);
            badge_pill(ui, &format!("Suffix: {suf}"), p.cyan);
            badge_pill(ui, &format!("Wildcard: {wc}"), p.purple);
            badge_pill(ui, &format!("Regex: {}", rstats.total_rules), p.amber);
        });
        ui.separator();
        for pat in &state.trie_entries {
            ui.label(egui::RichText::new(format!("· {pat}")).font(mono(10.5)));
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
        "pid,process_name,process_path,protocol,ip_version,state,local_ip,local_port,remote_ip,remote_port,domain,provider,bytes_sent,bytes_recv,tx_bps,rx_bps,rtt_ms,rule_action\n",
    );
    for c in conns {
        let dom = c.remote_domain.as_deref().unwrap_or("");
        let rtt = c.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_default();
        let act = c
            .matched_rule_action
            .map(|a| a.to_string())
            .unwrap_or_else(|| "ALLOW".to_string());
        out.push_str(&format!(
            "{},\"{}\",\"{}\",{},{},{},{},{},{},{},\"{}\",\"{}\",{},{},{:.1},{:.1},{},{}\n",
            c.pid,
            c.process_name.replace('"', "\"\""),
            c.process_path.replace('"', "\"\""),
            c.protocol,
            c.ip_version,
            c.state.label(),
            c.local_ip,
            c.local_port,
            c.remote_ip,
            c.remote_port,
            dom.replace('"', "\"\""),
            c.provider.replace('"', "\"\""),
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

fn save_rtrace_snapshot(conns: &[LiveConnection]) -> Result<String, String> {
    let path = TraceFile::default_save_path();
    let mut tf = TraceFile::new("Live RustyTrace OG capture");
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
