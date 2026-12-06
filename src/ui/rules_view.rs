//! Firewall Rules Manager & Full Per-App / Per-IP / CIDR / Domain / Port Rule Editor Modal!
use crate::core::firewall::{EnforcementScope, EventSeverity, RuleEnforcementState};
use crate::core::rule_engine::{
    detect_rule_conflicts, format_countdown, AccessRule, FlowQuery, IpTarget,
};
use crate::suffix_trie::{parse_blocklist_text, parse_regex_literal, BlocklistEntry};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::{
    current_timestamp_ms, Direction, ProtocolType, RuleAction, RuleDirection, RuleProtocol,
};
use crate::ui::charts::{badge_pill, format_time_hms, segmented_bar};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::OpenRuleRequest;
use eframe::egui::{self, Color32, Rounding, Stroke, Vec2};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScopeKind {
    AppAndIp,
    AppAndDomain,
    EntireApp,
    GlobalIp,
    GlobalDomain,
}

#[derive(Debug, Clone)]
pub struct RuleEditorModal {
    pub open: bool,
    pub editing_id: Option<u32>,
    pub scope: RuleScopeKind,
    pub process_path: String,
    pub process_name: String,
    pub remote_ip: String,
    pub remote_domain: String,
    pub port_spec: String,
    pub protocol: RuleProtocol,
    pub direction: RuleDirection,
    pub action: RuleAction,
    pub enabled: bool,
    pub temporary: bool,
    pub ttl_seconds: u64,
    pub note: String,
    pub kill_existing: bool,
    pub validation_error: Option<String>,
}

impl Default for RuleEditorModal {
    fn default() -> Self {
        Self {
            open: false,
            editing_id: None,
            scope: RuleScopeKind::AppAndIp,
            process_path: String::new(),
            process_name: String::new(),
            remote_ip: String::new(),
            remote_domain: String::new(),
            port_spec: String::new(),
            protocol: RuleProtocol::Any,
            direction: RuleDirection::Both,
            action: RuleAction::Block,
            enabled: true,
            temporary: false,
            ttl_seconds: 900,
            note: String::new(),
            kill_existing: true,
            validation_error: None,
        }
    }
}

impl RuleEditorModal {
    pub fn open_new(&mut self, kill_existing_default: bool) {
        *self = Self {
            open: true,
            kill_existing: kill_existing_default,
            ..Self::default()
        };
    }

    pub fn open_from_request(&mut self, req: OpenRuleRequest, kill_existing_default: bool) {
        let is_global = req.process_path.trim().is_empty() || req.process_path.trim() == "*";
        let scope = match (is_global, req.remote_ip.is_some(), req.remote_domain.is_some()) {
            (true, true, _) => RuleScopeKind::GlobalIp,
            (true, false, true) => RuleScopeKind::GlobalDomain,
            (false, true, _) => RuleScopeKind::AppAndIp,
            (false, false, true) => RuleScopeKind::AppAndDomain,
            _ => RuleScopeKind::EntireApp,
        };
        *self = Self {
            open: true,
            editing_id: None,
            scope,
            process_path: if is_global { "*".to_string() } else { req.process_path },
            process_name: req.process_name,
            remote_ip: req.remote_ip.unwrap_or_default(),
            remote_domain: req.remote_domain.unwrap_or_default(),
            port_spec: req.remote_port.map(|p| p.to_string()).unwrap_or_default(),
            protocol: RuleProtocol::Any,
            direction: RuleDirection::Both,
            action: RuleAction::Block,
            enabled: true,
            temporary: false,
            ttl_seconds: 900,
            note: String::new(),
            kill_existing: kill_existing_default,
            validation_error: None,
        };
    }

    pub fn open_edit(&mut self, rule: &AccessRule, kill_existing_default: bool) {
        let scope = if rule.is_global_app() {
            if rule.has_remote_ip() {
                RuleScopeKind::GlobalIp
            } else {
                RuleScopeKind::GlobalDomain
            }
        } else if rule.has_remote_ip() {
            RuleScopeKind::AppAndIp
        } else if rule.has_remote_domain() {
            RuleScopeKind::AppAndDomain
        } else {
            RuleScopeKind::EntireApp
        };
        let port_spec = match (rule.remote_port, rule.remote_port_end) {
            (Some(s), Some(e)) if e > s => format!("{s}-{e}"),
            (Some(s), _) => s.to_string(),
            _ => String::new(),
        };
        *self = Self {
            open: true,
            editing_id: Some(rule.rule_id),
            scope,
            process_path: rule.process_path.clone(),
            process_name: rule.process_name.clone(),
            remote_ip: rule.remote_ip.clone().unwrap_or_default(),
            remote_domain: rule.remote_domain.clone().unwrap_or_default(),
            port_spec,
            protocol: rule.protocol,
            direction: rule.direction,
            action: rule.action,
            enabled: rule.enabled,
            temporary: rule.temporary,
            ttl_seconds: rule.remaining_seconds().unwrap_or(rule.ttl_seconds).max(60),
            note: rule.note.clone(),
            kill_existing: kill_existing_default,
            validation_error: None,
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleImportTab {
    #[default]
    Backup,
    Blocklist,
    Presets,
}

pub struct RulesViewState {
    pub search: String,
    pub focus_search: bool,
    pub filter_kind: RuleFilterKind,
    pub confirm_purge: bool,
    pub status_msg: Option<(bool, String)>,
    // Collapsible What-If Rule Simulator
    pub show_tester: bool,
    pub test_app: String,
    pub test_ip: String,
    pub test_domain: String,
    pub test_port: String,
    pub test_proto: ProtocolType,
    pub test_dir: Direction,
    // Import / Blocklist / Offline Presets Modal
    pub import_open: bool,
    pub import_tab: RuleImportTab,
    pub import_text: String,
    pub import_replace: bool,
    pub import_max_rules: usize,
    pub import_status: Option<(bool, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleFilterKind {
    #[default]
    All,
    Permanent,
    Temporary,
    BlockOnly,
    AllowOnly,
}

impl Default for RulesViewState {
    fn default() -> Self {
        Self {
            search: String::new(),
            focus_search: false,
            filter_kind: RuleFilterKind::All,
            confirm_purge: false,
            status_msg: None,
            show_tester: false,
            test_app: "chrome.exe".to_string(),
            test_ip: "1.1.1.1".to_string(),
            test_domain: String::new(),
            test_port: "443".to_string(),
            test_proto: ProtocolType::Tcp,
            test_dir: Direction::Outbound,
            import_open: false,
            import_tab: RuleImportTab::Backup,
            import_text: String::new(),
            import_replace: false,
            import_max_rules: 200,
            import_status: None,
        }
    }
}

pub fn render(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    state: &mut RulesViewState,
    modal: &mut RuleEditorModal,
    kill_existing: bool,
) {
    let fw = &snap.firewall_summary;

    // Firewall Backend Status Banner
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let status_col = if fw.available {
                p.green
            } else if !fw.elevated {
                p.amber
            } else {
                p.red
            };
            badge_pill(
                ui,
                if fw.available {
                    "KERNEL ACTIVE"
                } else if !fw.elevated {
                    "NEEDS ADMIN"
                } else {
                    "OFFLINE"
                },
                status_col,
            );
            ui.label(egui::RichText::new(&fw.backend_name).strong().size(12.5));
            ui.label(
                egui::RichText::new(format!(
                    "· {} kernel filter(s)  ·  {} socket(s) killed",
                    fw.active_kernel_filters, snap.sockets_killed
                ))
                .font(mono(10.5))
                .color(p.text_muted),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("+ New Rule")
                                .color(if p.is_light { Color32::WHITE } else { p.extreme_bg })
                                .strong(),
                        )
                        .fill(p.accent),
                    )
                    .clicked()
                {
                    modal.open_new(kill_existing);
                }
                if ui
                    .button("Import / Lists...")
                    .on_hover_text("Import TOML/JSON rule backups, local hosts/Adblock blocklists, or offline presets")
                    .clicked()
                {
                    state.import_open = true;
                    state.import_status = None;
                }
                ui.menu_button(egui::RichText::new("Export ▼").font(mono(10.0)), |ui| {
                    if ui.button("Export TOML backup...").clicked() {
                        state.status_msg = match export_rules_toml(&snap.rules) {
                            Ok(path) => Some((true, format!("Exported {} rule(s) to {path}", snap.rules.len()))),
                            Err(e) => Some((false, format!("Export failed: {e}"))),
                        };
                        ui.close_menu();
                    }
                    if ui.button("Export JSON backup...").clicked() {
                        state.status_msg = match export_rules_json(&snap.rules) {
                            Ok(path) => Some((true, format!("Exported {} rule(s) to {path}", snap.rules.len()))),
                            Err(e) => Some((false, format!("Export failed: {e}"))),
                        };
                        ui.close_menu();
                    }
                });
                if ui
                    .button("Resync Kernel")
                    .on_hover_text("Purge & re-apply all enabled rules to the OS firewall")
                    .clicked()
                {
                    hub.send(HubCommand::ResyncRules { kill_existing });
                }
                if state.confirm_purge {
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("Confirm Purge All")
                                    .color(crate::ui::theme::best_text_on(p.red))
                                    .strong(),
                            )
                            .fill(p.red),
                        )
                        .clicked()
                    {
                        hub.send(HubCommand::PurgeAllRules);
                        state.confirm_purge = false;
                    }
                    if ui.button("Cancel").clicked() {
                        state.confirm_purge = false;
                    }
                } else if ui.button("Purge All...").clicked() {
                    state.confirm_purge = true;
                }
            });
        });
        ui.label(egui::RichText::new(&fw.status_detail).size(11.0).color(p.text_muted));
    });

    ui.add_space(6.0);

    // Search & Filters
    let conflicts = detect_rule_conflicts(&snap.rules);
    ui.horizontal_wrapped(|ui| {
        let sr = ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Filter rules (#id, app, IP, domain, port, note)...")
                .desired_width(260.0),
        );
        if state.focus_search {
            sr.request_focus();
            state.focus_search = false;
        }
        if !state.search.is_empty() && ui.small_button("×").clicked() {
            state.search.clear();
        }
        ui.separator();
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::All, "All");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::Permanent, "Permanent");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::Temporary, "Temporary");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::BlockOnly, "Block");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::AllowOnly, "Allow");
        ui.separator();
        ui.toggle_value(&mut state.show_tester, "Test Rule (What-If)");
        if !conflicts.is_empty() {
            badge_pill(
                ui,
                &format!("{} shadowed", conflicts.len()),
                p.amber,
            )
            .on_hover_text("One or more rules are shadowed or duplicated by a higher-priority rule.");
        }
    });

    if let Some((ok, ref msg)) = state.status_msg.clone() {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(msg)
                    .size(10.5)
                    .font(mono(10.0))
                    .color(if ok { p.green } else { p.red }),
            );
            if ui.small_button("×").clicked() {
                state.status_msg = None;
            }
        });
    }

    if state.show_tester {
        ui.add_space(5.0);
        render_what_if_tester(ui, p, snap, state);
    }

    ui.add_space(6.0);

    let terms: Vec<String> = state
        .search
        .split_whitespace()
        .map(|s| s.to_lowercase())
        .collect();
    let rules: Vec<&AccessRule> = snap
        .rules
        .iter()
        .filter(|r| {
            let kind_ok = match state.filter_kind {
                RuleFilterKind::All => true,
                RuleFilterKind::Permanent => !r.temporary,
                RuleFilterKind::Temporary => r.temporary,
                RuleFilterKind::BlockOnly => r.action == RuleAction::Block,
                RuleFilterKind::AllowOnly => r.action == RuleAction::Allow,
            };
            if !kind_ok {
                return false;
            }
            if terms.is_empty() {
                return true;
            }
            let id_str = format!("#{}", r.rule_id);
            let target_l = r.target_summary().to_lowercase();
            let proc_path_l = r.process_path.to_lowercase();
            let proc_name_l = r.process_name.to_lowercase();
            let note_l = r.note.to_lowercase();
            let action_l = r.action.to_string().to_lowercase();
            let proto_l = r.protocol.to_string().to_lowercase();
            let dir_l = r.direction.to_string().to_lowercase();
            terms.iter().all(|t| {
                id_str.contains(t)
                    || proc_path_l.contains(t)
                    || proc_name_l.contains(t)
                    || target_l.contains(t)
                    || note_l.contains(t)
                    || action_l.contains(t)
                    || proto_l.contains(t)
                    || dir_l.contains(t)
            })
        })
        .collect();

    let table_h = (ui.available_height() - 140.0).max(200.0);
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(6.0)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(table_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if rules.is_empty() {
                        ui.add_space(32.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("No firewall rules defined.")
                                    .size(14.0)
                                    .color(p.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "Click '+ New Rule' or block from Dashboard, Traffic Graph, or Connections.",
                                )
                                .size(11.5)
                                .color(p.text_dim),
                            );
                        });
                        ui.add_space(32.0);
                        return;
                    }

                    for (idx, r) in rules.iter().enumerate() {
                        let enf = snap
                            .rule_states
                            .get(&r.rule_id)
                            .cloned()
                            .unwrap_or(RuleEnforcementState::Disabled);
                        let bg = p.row_bg(false, false, idx % 2 == 1);
                        egui::Frame::none()
                            .fill(bg)
                            .stroke(Stroke::new(0.5_f32, p.grid))
                            .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    // Priority reorder (lower rule_id = higher priority)
                                    let global_pos = snap
                                        .rules
                                        .iter()
                                        .position(|gr| gr.rule_id == r.rule_id);
                                    let prev_id = global_pos
                                        .and_then(|pos| pos.checked_sub(1))
                                        .and_then(|pos| snap.rules.get(pos))
                                        .map(|gr| gr.rule_id);
                                    let next_id = global_pos
                                        .and_then(|pos| snap.rules.get(pos + 1))
                                        .map(|gr| gr.rule_id);
                                    let up_btn = ui.add_enabled(
                                        prev_id.is_some(),
                                        egui::Button::new(egui::RichText::new("▲").font(mono(9.0)))
                                            .min_size(Vec2::new(20.0, 18.0)),
                                    );
                                    if let Some(pid) = prev_id {
                                        if up_btn
                                            .on_hover_text(format!(
                                                "Raise priority (swap with #{pid})"
                                            ))
                                            .clicked()
                                        {
                                            hub.send(HubCommand::SwapRulePriority {
                                                id_a: r.rule_id,
                                                id_b: pid,
                                            });
                                        }
                                    }
                                    let dn_btn = ui.add_enabled(
                                        next_id.is_some(),
                                        egui::Button::new(egui::RichText::new("▼").font(mono(9.0)))
                                            .min_size(Vec2::new(20.0, 18.0)),
                                    );
                                    if let Some(nid) = next_id {
                                        if dn_btn
                                            .on_hover_text(format!(
                                                "Lower priority (swap with #{nid})"
                                            ))
                                            .clicked()
                                        {
                                            hub.send(HubCommand::SwapRulePriority {
                                                id_a: r.rule_id,
                                                id_b: nid,
                                            });
                                        }
                                    }

                                    // Rule priority ID
                                    ui.label(
                                        egui::RichText::new(format!("#{}", r.rule_id))
                                            .font(mono(10.5))
                                            .color(p.text_dim),
                                    );

                                    // Action pill
                                    let acol = if !r.enabled {
                                        p.text_dim
                                    } else if r.action == RuleAction::Block {
                                        p.red
                                    } else {
                                        p.green
                                    };
                                    badge_pill(ui, &r.action.to_string(), acol);

                                    // Enforcement badge with hover detail
                                    let ecol = match &enf {
                                        RuleEnforcementState::Active {
                                            scope: EnforcementScope::HostWideIp { .. },
                                            ..
                                        } => p.cyan,
                                        RuleEnforcementState::Active { .. } => p.green,
                                        RuleEnforcementState::NeedsElevation
                                        | RuleEnforcementState::PendingAppPath { .. }
                                        | RuleEnforcementState::PendingDns { .. } => p.amber,
                                        RuleEnforcementState::Error(_) => p.red,
                                        _ => p.text_dim,
                                    };
                                    let eresp = badge_pill(ui, enf.short_badge(), ecol);
                                    eresp.on_hover_text(describe_enforcement(&enf));

                                    // Direction + Protocol
                                    badge_pill(
                                        ui,
                                        &format!("{} · {}", r.direction, r.protocol),
                                        p.accent,
                                    );

                                    // App -> Target
                                    ui.label(
                                        egui::RichText::new(r.app_display())
                                            .strong()
                                            .size(12.0)
                                            .color(if r.enabled { p.text } else { p.text_dim }),
                                    )
                                    .on_hover_text(&r.process_path);
                                    ui.label(egui::RichText::new("→").font(mono(11.0)).color(p.text_dim));
                                    ui.label(
                                        egui::RichText::new(r.target_summary())
                                            .font(mono(11.5))
                                            .color(if r.enabled { p.cyan } else { p.text_dim }),
                                    );

                                    if !r.note.is_empty() {
                                        ui.label(
                                            egui::RichText::new(format!("({})", r.note))
                                                .size(10.5)
                                                .color(p.text_muted),
                                        );
                                    }

                                    // Conflict / shadowing warning badge
                                    if let Some(warns) = conflicts.get(&r.rule_id) {
                                        let is_conflict =
                                            warns.iter().any(|w| w.starts_with("CONFLICT"));
                                        badge_pill(
                                            ui,
                                            if is_conflict { "CONFLICT" } else { "SHADOWED" },
                                            if is_conflict { p.red } else { p.amber },
                                        )
                                        .on_hover_text(warns.join("\n"));
                                    }

                                    // Session hit counter badge
                                    let hits = snap.rule_hits.get(&r.rule_id);
                                    let (hit_lbl, hit_col, hit_tip) = match hits {
                                        Some(h) if h.active_matches > 0 || h.total_hits > 0 => {
                                            let last = h
                                                .last_hit_ms
                                                .map(|ms| format!("Last hit: {}", format_time_hms(ms)))
                                                .unwrap_or_else(|| "Last hit: —".to_string());
                                            (
                                                format!(
                                                    "{} act · {} hits",
                                                    h.active_matches, h.total_hits
                                                ),
                                                if h.active_matches > 0 {
                                                    if r.action == RuleAction::Block {
                                                        p.red
                                                    } else {
                                                        p.green
                                                    }
                                                } else {
                                                    p.text_muted
                                                },
                                                format!(
                                                    "Active matching sockets: {}\nSession hits: {}\n{}",
                                                    h.active_matches, h.total_hits, last
                                                ),
                                            )
                                        }
                                        _ => (
                                            "0 hits".to_string(),
                                            p.text_dim,
                                            "No connections matched this rule in the current session."
                                                .to_string(),
                                        ),
                                    };
                                    badge_pill(ui, &hit_lbl, hit_col).on_hover_text(hit_tip);

                                    // Right side: Lifetime + Actions
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("Delete")
                                                            .size(10.0)
                                                            .color(p.red),
                                                    )
                                                    .min_size(Vec2::new(48.0, 21.0)),
                                                )
                                                .clicked()
                                            {
                                                hub.send(HubCommand::DeleteRule(r.rule_id));
                                            }
                                            if ui.small_button("Edit").clicked() {
                                                modal.open_edit(r, kill_existing);
                                            }
                                            let tog = if r.enabled { "Pause" } else { "Enable" };
                                            if ui.small_button(tog).clicked() {
                                                hub.send(HubCommand::ToggleRule {
                                                    rule_id: r.rule_id,
                                                    kill_existing,
                                                });
                                            }
                                            if r.temporary {
                                                if ui
                                                    .small_button("Make Perm")
                                                    .on_hover_text(
                                                        "Convert to persistent permanent rule",
                                                    )
                                                    .clicked()
                                                {
                                                    hub.send(HubCommand::MakeRulePermanent(
                                                        r.rule_id,
                                                    ));
                                                }
                                                if ui
                                                    .small_button("+15m")
                                                    .on_hover_text("Extend timer by 15 minutes")
                                                    .clicked()
                                                {
                                                    hub.send(HubCommand::ExtendRule {
                                                        rule_id: r.rule_id,
                                                        extra_seconds: 900,
                                                    });
                                                }
                                            } else {
                                                badge_pill(ui, "PERMANENT", p.purple);
                                            }
                                        },
                                    );
                                });

                                // Ticking live TTL countdown progress bar for temporary rules!
                                if r.temporary {
                                    if let (Some(rem), Some(frac)) =
                                        (r.remaining_seconds(), r.remaining_fraction())
                                    {
                                        ui.add_space(4.0);
                                        segmented_bar(
                                            ui,
                                            p,
                                            13.0,
                                            frac,
                                            with_alpha(
                                                if rem < 60 { p.red } else { p.amber },
                                                180,
                                            ),
                                            &format!("TEMP · {} left", format_countdown(rem)),
                                            &format!("initial {}s", r.ttl_seconds),
                                        );
                                    }
                                }
                            });
                    }
                });
        });

    ui.add_space(6.0);

    // Compact Firewall Audit Log
    p.card_frame_compact().show(ui, |ui| {
        ui.label(
            egui::RichText::new("Kernel Firewall Audit Log")
                .size(11.5)
                .strong()
                .color(p.text_muted),
        );
        egui::ScrollArea::vertical()
            .id_salt("fw_audit_log")
            .max_height(88.0)
            .show(ui, |ui| {
                for ev in snap.firewall_events.iter().take(40) {
                    let col = match ev.severity {
                        EventSeverity::Success => p.green,
                        EventSeverity::Warning => p.amber,
                        EventSeverity::Error => p.red,
                        EventSeverity::Info => p.text_muted,
                    };
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format_time_hms(ev.timestamp_ms))
                                .font(mono(9.5))
                                .color(p.text_dim),
                        );
                        ui.label(egui::RichText::new(&ev.message).font(mono(10.0)).color(col));
                    });
                }
            });
    });

    // Import / Blocklist / Offline Presets modal window
    if state.import_open {
        draw_import_modal(ui.ctx(), p, hub, state, kill_existing);
    }
}

fn render_what_if_tester(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    state: &mut RulesViewState,
) {
    p.card_frame_compact().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("What-If Rule Simulator").strong().size(11.5));
            ui.label(
                egui::RichText::new("Evaluate a hypothetical flow against active rules in priority order:")
                    .size(10.5)
                    .color(p.text_muted),
            );
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("App").size(10.5).color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut state.test_app)
                    .hint_text("chrome.exe")
                    .desired_width(120.0),
            );
            ui.label(egui::RichText::new("IP").size(10.5).color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut state.test_ip)
                    .hint_text("1.1.1.1")
                    .desired_width(115.0),
            );
            ui.label(egui::RichText::new("Domain").size(10.5).color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut state.test_domain)
                    .hint_text("optional")
                    .desired_width(140.0),
            );
            ui.label(egui::RichText::new("Port").size(10.5).color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut state.test_port)
                    .hint_text("443")
                    .desired_width(52.0),
            );
            egui::ComboBox::from_id_salt("whatif_proto")
                .selected_text(format!("{:?}", state.test_proto).to_uppercase())
                .width(64.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.test_proto, ProtocolType::Tcp, "TCP");
                    ui.selectable_value(&mut state.test_proto, ProtocolType::Udp, "UDP");
                    ui.selectable_value(&mut state.test_proto, ProtocolType::Icmp, "ICMP");
                });
            egui::ComboBox::from_id_salt("whatif_dir")
                .selected_text(match state.test_dir {
                    Direction::Inbound => "Inbound",
                    _ => "Outbound",
                })
                .width(82.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.test_dir, Direction::Outbound, "Outbound");
                    ui.selectable_value(&mut state.test_dir, Direction::Inbound, "Inbound");
                });
        });

        let port_res = if state.test_port.trim().is_empty() {
            Ok(0u16)
        } else {
            state.test_port.trim().parse::<u16>()
        };
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| match port_res {
            Err(_) => {
                badge_pill(ui, "INVALID PORT", p.red);
            }
            Ok(port) => {
                let dom_trim = state.test_domain.trim();
                let app_trim = state.test_app.trim();
                let app_base = crate::core::rule_engine::basename_of(app_trim);
                let fq = FlowQuery {
                    process_name: &app_base,
                    process_path: app_trim,
                    remote_ip: state.test_ip.trim(),
                    remote_port: port,
                    remote_domain: (!dom_trim.is_empty()).then_some(dom_trim),
                    protocol: state.test_proto,
                    direction: state.test_dir,
                };
                let mut matches: Vec<&AccessRule> =
                    snap.rules.iter().filter(|r| r.matches_flow(&fq)).collect();
                matches.sort_by_key(|r| r.rule_id);
                if let Some(winner) = matches.first() {
                    let col = if winner.action == RuleAction::Block {
                        p.red
                    } else {
                        p.green
                    };
                    badge_pill(
                        ui,
                        &format!("{} (by #{})", winner.action, winner.rule_id),
                        col,
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} → {}",
                            winner.app_display(),
                            winner.target_summary()
                        ))
                        .font(mono(10.5)),
                    );
                    if matches.len() > 1 {
                        let others: Vec<String> = matches[1..]
                            .iter()
                            .map(|r| format!("#{} ({})", r.rule_id, r.action))
                            .collect();
                        ui.label(
                            egui::RichText::new(format!(
                                "· shadowed matches: {}",
                                others.join(", ")
                            ))
                            .font(mono(10.0))
                            .color(p.amber),
                        );
                    }
                } else {
                    badge_pill(ui, "DEFAULT ALLOW", p.green);
                    ui.label(
                        egui::RichText::new("No active rule matches this flow.")
                            .size(10.5)
                            .color(p.text_muted),
                    );
                }
            }
        });
    });
}

#[derive(Debug, Serialize, Deserialize)]
struct RuleBackupFile {
    #[serde(default = "default_backup_schema")]
    schema_version: u32,
    rules: Vec<AccessRule>,
    #[serde(default = "chrono::Utc::now")]
    saved_at: chrono::DateTime<chrono::Utc>,
}

fn default_backup_schema() -> u32 {
    2
}

fn export_rules_toml(rules: &[AccessRule]) -> std::io::Result<String> {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(format!(
        "rustytrace_rules_{}.toml",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    let payload = RuleBackupFile {
        schema_version: 2,
        rules: rules.to_vec(),
        saved_at: chrono::Utc::now(),
    };
    let text = toml::to_string_pretty(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    std::fs::write(&path, text)?;
    Ok(path.display().to_string())
}

fn export_rules_json(rules: &[AccessRule]) -> std::io::Result<String> {
    let mut path = dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(format!(
        "rustytrace_rules_{}.json",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    let text = serde_json::to_string_pretty(rules)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    std::fs::write(&path, text)?;
    Ok(path.display().to_string())
}

fn parse_backup_rules(text: &str) -> Result<Vec<AccessRule>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Paste or load a TOML or JSON rules backup first.".to_string());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<AccessRule>>(trimmed)
            .map_err(|e| format!("Invalid JSON rule array: {e}"))
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<RuleBackupFile>(trimmed)
            .map(|f| f.rules)
            .map_err(|e| format!("Invalid JSON backup object: {e}"))
    } else {
        toml::from_str::<RuleBackupFile>(trimmed)
            .map(|f| f.rules)
            .map_err(|e| format!("Invalid TOML rules file: {e}"))
    }
}

fn build_preset_rules(preset: &str) -> Vec<AccessRule> {
    let now = current_timestamp_ms();
    let make_ip_port = |ip: &str, port: u16, proto: RuleProtocol, action: RuleAction, note: &str| {
        AccessRule {
            rule_id: 0,
            process_path: "*".to_string(),
            process_name: "*".to_string(),
            remote_ip: Some(ip.to_string()),
            remote_domain: None,
            remote_port: Some(port),
            remote_port_end: None,
            protocol: proto,
            action,
            direction: RuleDirection::Outbound,
            enabled: true,
            temporary: false,
            ttl_seconds: 0,
            created_at: now,
            expires_at: None,
            note: note.to_string(),
        }
    };
    const RESOLVERS: &[(&str, &str)] = &[
        ("1.1.1.1", "Cloudflare DNS"),
        ("1.0.0.1", "Cloudflare DNS"),
        ("8.8.8.8", "Google DNS"),
        ("8.8.4.4", "Google DNS"),
        ("9.9.9.9", "Quad9 DNS"),
        ("149.112.112.112", "Quad9 DNS"),
        ("94.140.14.14", "AdGuard DNS"),
        ("208.67.222.222", "OpenDNS"),
    ];
    match preset {
        "doh" => RESOLVERS
            .iter()
            .map(|(ip, lbl)| {
                make_ip_port(
                    ip,
                    443,
                    RuleProtocol::Any,
                    RuleAction::Block,
                    &format!("Preset: Block DoH ({lbl})"),
                )
            })
            .collect(),
        "dot" => RESOLVERS
            .iter()
            .map(|(ip, lbl)| {
                make_ip_port(
                    ip,
                    853,
                    RuleProtocol::Tcp,
                    RuleAction::Block,
                    &format!("Preset: Block DoT ({lbl})"),
                )
            })
            .collect(),
        "smb" => vec![
            make_ip_port("10.0.0.0/8", 445, RuleProtocol::Tcp, RuleAction::Allow, "Preset: Allow LAN SMB"),
            make_ip_port("172.16.0.0/12", 445, RuleProtocol::Tcp, RuleAction::Allow, "Preset: Allow LAN SMB"),
            make_ip_port("192.168.0.0/16", 445, RuleProtocol::Tcp, RuleAction::Allow, "Preset: Allow LAN SMB"),
            make_ip_port("0.0.0.0/0", 445, RuleProtocol::Tcp, RuleAction::Block, "Preset: Block WAN SMB (445)"),
        ],
        "telnet" => vec![make_ip_port(
            "0.0.0.0/0",
            23,
            RuleProtocol::Tcp,
            RuleAction::Block,
            "Preset: Block Telnet (23)",
        )],
        _ => Vec::new(),
    }
}

fn draw_import_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    hub: &TelemetryHub,
    state: &mut RulesViewState,
    kill_existing: bool,
) {
    let mut close_now = false;
    egui::Window::new("Import Rules & Offline Blocklists")
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .default_width(580.0)
        .min_width(500.0)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut state.import_tab, RuleImportTab::Backup, "Backup (.toml / .json)");
                ui.selectable_value(
                    &mut state.import_tab,
                    RuleImportTab::Blocklist,
                    "Blocklist (hosts / Adblock / CIDR)",
                );
                ui.selectable_value(&mut state.import_tab, RuleImportTab::Presets, "Offline Presets");
            });
            ui.separator();

            match state.import_tab {
                RuleImportTab::Backup => {
                    ui.horizontal(|ui| {
                        if ui.button("Open File...").clicked() {
                            if let Some(path) = crate::platform::pick_open_file(
                                "Select RustyTrace Rules Backup",
                                "Rule Backups (*.toml;*.json)\0*.toml;*.json\0All Files (*.*)\0*.*\0\0",
                            ) {
                                match std::fs::read_to_string(&path) {
                                    Ok(txt) => {
                                        state.import_text = txt;
                                        state.import_status =
                                            Some((true, format!("Loaded {path}")));
                                    }
                                    Err(e) => {
                                        state.import_status =
                                            Some((false, format!("Read error: {e}")));
                                    }
                                }
                            }
                        }
                        ui.checkbox(&mut state.import_replace, "Replace all existing rules");
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("rule_import_backup_scroll")
                        .max_height(210.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut state.import_text)
                                    .font(mono(10.0))
                                    .desired_rows(10)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("Paste rules.toml or JSON rule array here..."),
                            );
                        });
                    ui.add_space(4.0);
                    let parsed = if state.import_text.trim().is_empty() {
                        None
                    } else {
                        Some(parse_backup_rules(&state.import_text))
                    };
                    if let Some(ref res) = parsed {
                        match res {
                            Ok(list) => {
                                badge_pill(
                                    ui,
                                    &format!("Parsed {} rule(s)", list.len()),
                                    p.green,
                                );
                            }
                            Err(err) => {
                                ui.label(egui::RichText::new(err).size(10.5).color(p.red));
                            }
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Close").clicked() {
                            close_now = true;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let can_import = matches!(parsed, Some(Ok(ref v)) if !v.is_empty() || state.import_replace);
                            if ui
                                .add_enabled(can_import, egui::Button::new("Import Backup"))
                                .clicked()
                            {
                                if let Some(Ok(list)) = parsed {
                                    hub.send(HubCommand::ImportRules {
                                        rules: list,
                                        replace: state.import_replace,
                                        kill_existing,
                                    });
                                    state.import_text.clear();
                                    close_now = true;
                                }
                            }
                        });
                    });
                }
                RuleImportTab::Blocklist => {
                    ui.label(
                        egui::RichText::new(
                            "Supports local hosts (0.0.0.0 domain), Adblock (||domain^ / @@||allow^), plain domains, *.wildcards, =exact, /regex/i, and IPv4/IPv6/CIDR.",
                        )
                        .size(10.5)
                        .color(p.text_muted),
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Open Local File...").clicked() {
                            if let Some(path) = crate::platform::pick_open_file(
                                "Select Offline Blocklist",
                                "Blocklists (*.txt;*.hosts;*.list;*.csv)\0*.txt;*.hosts;*.list;*.csv\0All Files (*.*)\0*.*\0\0",
                            ) {
                                match std::fs::read_to_string(&path) {
                                    Ok(txt) => {
                                        state.import_text = txt;
                                        state.import_status =
                                            Some((true, format!("Loaded {path}")));
                                    }
                                    Err(e) => {
                                        state.import_status =
                                            Some((false, format!("Read error: {e}")));
                                    }
                                }
                            }
                        }
                        ui.label(egui::RichText::new("Max rules per import:").size(10.5));
                        ui.add(
                            egui::DragValue::new(&mut state.import_max_rules)
                                .range(1..=500)
                                .speed(5),
                        );
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("rule_import_bl_scroll")
                        .max_height(190.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut state.import_text)
                                    .font(mono(10.0))
                                    .desired_rows(9)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("0.0.0.0 ads.example.com\n||tracker.io^\n@@||safe.tracker.io^\n198.51.100.0/24"),
                            );
                        });
                    let entries = parse_blocklist_text(&state.import_text);
                    let mut dom_cnt = 0usize;
                    let mut allow_cnt = 0usize;
                    let mut ip_cnt = 0usize;
                    for e in &entries {
                        match e {
                            BlocklistEntry::BlockDomain(_) => dom_cnt += 1,
                            BlocklistEntry::AllowDomain(_) => allow_cnt += 1,
                            BlocklistEntry::BlockIp(_) => ip_cnt += 1,
                        }
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        badge_pill(ui, &format!("Block domains: {dom_cnt}"), p.red);
                        badge_pill(ui, &format!("Allow domains: {allow_cnt}"), p.green);
                        badge_pill(ui, &format!("Block IPs/CIDRs: {ip_cnt}"), p.cyan);
                    });
                    let cap = state.import_max_rules.clamp(1, 500);
                    if entries.len() > cap {
                        ui.label(
                            egui::RichText::new(format!(
                                "Note: Parsed {} entries — capped at first {cap} rules to keep the OS kernel firewall fast.",
                                entries.len()
                            ))
                            .size(10.0)
                            .color(p.amber),
                        );
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Close").clicked() {
                            close_now = true;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    !entries.is_empty(),
                                    egui::Button::new(format!(
                                        "Import {} Entry(s)",
                                        entries.len().min(cap)
                                    )),
                                )
                                .clicked()
                            {
                                let now = current_timestamp_ms();
                                // Place explicit Allow exceptions before Block rules so they take priority.
                                let mut ordered: Vec<&BlocklistEntry> = entries
                                    .iter()
                                    .filter(|e| matches!(e, BlocklistEntry::AllowDomain(_)))
                                    .chain(
                                        entries
                                            .iter()
                                            .filter(|e| !matches!(e, BlocklistEntry::AllowDomain(_))),
                                    )
                                    .take(cap)
                                    .collect();
                                let rules: Vec<AccessRule> = ordered
                                    .drain(..)
                                    .map(|e| match e {
                                        BlocklistEntry::BlockDomain(d) => AccessRule {
                                            rule_id: 0,
                                            process_path: "*".to_string(),
                                            process_name: "*".to_string(),
                                            remote_domain: Some(d.clone()),
                                            action: RuleAction::Block,
                                            direction: RuleDirection::Outbound,
                                            created_at: now,
                                            note: "Imported blocklist".to_string(),
                                            ..AccessRule::default()
                                        },
                                        BlocklistEntry::AllowDomain(d) => AccessRule {
                                            rule_id: 0,
                                            process_path: "*".to_string(),
                                            process_name: "*".to_string(),
                                            remote_domain: Some(d.clone()),
                                            action: RuleAction::Allow,
                                            direction: RuleDirection::Outbound,
                                            created_at: now,
                                            note: "Imported allowlist".to_string(),
                                            ..AccessRule::default()
                                        },
                                        BlocklistEntry::BlockIp(ip) => AccessRule {
                                            rule_id: 0,
                                            process_path: "*".to_string(),
                                            process_name: "*".to_string(),
                                            remote_ip: Some(ip.clone()),
                                            action: RuleAction::Block,
                                            direction: RuleDirection::Outbound,
                                            created_at: now,
                                            note: "Imported blocklist".to_string(),
                                            ..AccessRule::default()
                                        },
                                    })
                                    .collect();
                                hub.send(HubCommand::ImportRules {
                                    rules,
                                    replace: false,
                                    kill_existing,
                                });
                                state.import_text.clear();
                                close_now = true;
                            }
                        });
                    });
                }
                RuleImportTab::Presets => {
                    ui.label(
                        egui::RichText::new(
                            "Built-in offline rule packs (zero external downloads; duplicates are skipped automatically).",
                        )
                        .size(10.5)
                        .color(p.text_muted),
                    );
                    ui.add_space(6.0);
                    for (id, title, desc) in [
                        (
                            "doh",
                            "Block Public DoH Resolvers (Port 443)",
                            "Blocks Cloudflare, Google, Quad9, AdGuard & OpenDNS IPs on TCP/UDP 443 so apps use system DNS.",
                        ),
                        (
                            "dot",
                            "Block Public DoT Resolvers (Port 853)",
                            "Blocks DNS-over-TLS to major public DNS resolvers on TCP 853.",
                        ),
                        (
                            "smb",
                            "Block Non-LAN SMB (TCP 445)",
                            "Allows RFC1918 LAN subnets (10/8, 172.16/12, 192.168/16) and blocks outbound internet SMB.",
                        ),
                        (
                            "telnet",
                            "Block Outbound Telnet (TCP 23)",
                            "Blocks unencrypted outbound Telnet sessions.",
                        ),
                    ] {
                        p.card_frame_compact().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(egui::RichText::new(title).strong().size(11.5));
                                    ui.label(
                                        egui::RichText::new(desc)
                                            .size(10.0)
                                            .color(p.text_muted),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Add Preset").clicked() {
                                            hub.send(HubCommand::ImportRules {
                                                rules: build_preset_rules(id),
                                                replace: false,
                                                kill_existing,
                                            });
                                            close_now = true;
                                        }
                                    },
                                );
                            });
                        });
                        ui.add_space(4.0);
                    }
                    ui.add_space(4.0);
                    if ui.button("Close").clicked() {
                        close_now = true;
                    }
                }
            }

            if let Some((ok, ref msg)) = state.import_status {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(msg)
                        .size(10.0)
                        .color(if ok { p.green } else { p.red }),
                );
            }
        });

    if close_now {
        state.import_open = false;
    }
}

fn describe_enforcement(st: &RuleEnforcementState) -> String {
    match st {
        RuleEnforcementState::Active {
            backend,
            scope,
            filter_count,
            persistent,
            resolved_targets,
        } => {
            let scope_label = match scope {
                crate::core::firewall::EnforcementScope::PerAppKernelWfp => {
                    "Per-app (Windows Filtering Platform)".to_string()
                }
                crate::core::firewall::EnforcementScope::PerAppCgroupNft => {
                    "Per-app (nftables cgroup v2)".to_string()
                }
                crate::core::firewall::EnforcementScope::HostWideIp { reason } => {
                    format!("Host-wide IP ({reason})")
                }
            };
            format!(
                "Enforced by {backend}\nScope: {scope_label}\nKernel filters: {filter_count}\nPersistent across reboot: {}\nTargets: {}",
                if *persistent { "Yes" } else { "No" },
                resolved_targets.join(", ")
            )
        }
        RuleEnforcementState::NeedsElevation => {
            "Rule saved locally. Click 'Elevate (Admin)' in the top bar to enforce inside the OS kernel.".to_string()
        }
        RuleEnforcementState::Disabled => "Rule paused/disabled by user.".to_string(),
        RuleEnforcementState::Expired => "Temporary TTL expired.".to_string(),
        RuleEnforcementState::PendingAppPath { hint } => hint.clone(),
        RuleEnforcementState::PendingDns { domain } => {
            format!("Waiting for DNS resolution of '{domain}'.")
        }
        RuleEnforcementState::Error(e) => format!("Firewall error: {e}"),
    }
}

/// Draw the Create / Edit Access Rule modal window.
pub fn draw_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    hub: &TelemetryHub,
    m: &mut RuleEditorModal,
) {
    if !m.open {
        return;
    }

    let title = match m.editing_id {
        Some(id) => format!("Edit Firewall Rule #{id}"),
        None => "Create Firewall Rule".to_string(),
    };

    let mut close_now = false;
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .default_width(520.0)
        .min_width(520.0)
        .show(ctx, |ui| {
            // 1. Scope selector
            ui.label(egui::RichText::new("Rule Scope").size(11.0).color(p.text_muted));
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut m.scope, RuleScopeKind::AppAndIp, "App + IP/CIDR");
                ui.selectable_value(&mut m.scope, RuleScopeKind::AppAndDomain, "App + Domain");
                ui.selectable_value(&mut m.scope, RuleScopeKind::EntireApp, "Entire App");
                ui.selectable_value(&mut m.scope, RuleScopeKind::GlobalIp, "Global IP/CIDR");
                ui.selectable_value(&mut m.scope, RuleScopeKind::GlobalDomain, "Global Domain");
            });

            ui.add_space(6.0);

            // 2. Application picker (when not global)
            let needs_app = matches!(
                m.scope,
                RuleScopeKind::AppAndIp | RuleScopeKind::AppAndDomain | RuleScopeKind::EntireApp
            );
            if needs_app {
                ui.label(
                    egui::RichText::new("Application executable path or process name")
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut m.process_path)
                            .hint_text(r"C:\Program Files\...\app.exe  or  chrome.exe")
                            .desired_width(355.0),
                    );
                    if ui.button("Browse...").clicked() {
                        if let Some(picked) = crate::platform::pick_executable_file() {
                            m.process_name = crate::core::rule_engine::basename_of(&picked);
                            m.process_path = picked;
                        }
                    }
                    egui::ComboBox::from_id_salt("pick_running_app")
                        .selected_text("Pick")
                        .width(68.0)
                        .show_ui(ui, |ui| {
                            for app in &snap.app_summaries {
                                let label = format!("{} ({}c)", app.name, app.active_connections);
                                if ui.selectable_label(false, label).clicked() {
                                    m.process_name = app.name.clone();
                                    m.process_path = if app.exe_path.is_empty() {
                                        app.name.clone()
                                    } else {
                                        app.exe_path.clone()
                                    };
                                }
                            }
                        });
                });
                ui.add_space(6.0);
            }

            // 3. Remote IP / CIDR
            if matches!(m.scope, RuleScopeKind::AppAndIp | RuleScopeKind::GlobalIp) {
                ui.label(
                    egui::RichText::new("Remote IP address or CIDR subnet (IPv4 or IPv6)")
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut m.remote_ip)
                            .hint_text("e.g. 1.1.1.1  or  104.16.0.0/12  or  2606:4700::1")
                            .desired_width(320.0),
                    );
                    let trimmed = m.remote_ip.trim();
                    if !trimmed.is_empty() {
                        match IpTarget::parse(trimmed) {
                            Ok(t) => {
                                badge_pill(ui, &format!("OK {}", t.to_canonical()), p.green);
                            }
                            Err(_) => {
                                badge_pill(ui, "INVALID IP", p.red);
                            }
                        }
                    }
                });
                ui.add_space(6.0);
            }

            // 4. Remote Domain
            if matches!(
                m.scope,
                RuleScopeKind::AppAndDomain | RuleScopeKind::GlobalDomain
            ) {
                ui.label(
                    egui::RichText::new(
                        "Remote Domain (suffix, =exact, *.strict-wildcard, or /regex/i)",
                    )
                    .size(11.0)
                    .color(p.text_muted),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut m.remote_domain)
                            .hint_text("e.g. tracker.io  |  =api.foo.com  |  *.ads.net  |  /^ads\\./i")
                            .desired_width(370.0),
                    );
                    let dt = m.remote_domain.trim();
                    if !dt.is_empty() {
                        if dt.starts_with('/') {
                            match parse_regex_literal(dt)
                                .and_then(|(b, _)| regex::Regex::new(&format!("(?i){b}")).ok())
                            {
                                Some(_) => {
                                    badge_pill(ui, "REGEX OK", p.amber);
                                }
                                None => {
                                    badge_pill(ui, "BAD REGEX", p.red);
                                }
                            }
                        } else if dt.starts_with('=') {
                            badge_pill(ui, "EXACT", p.accent);
                        } else if dt.starts_with("*.") {
                            badge_pill(ui, "SUBDOMAIN", p.purple);
                        } else {
                            badge_pill(ui, "SUFFIX", p.cyan);
                        }
                    }
                });
                ui.add_space(6.0);
            }

            // 5. Action / Direction / Protocol / Port
            ui.columns(2, |cols| {
                cols[0].label(egui::RichText::new("Action").size(11.0).color(p.text_muted));
                cols[0].horizontal(|ui| {
                    ui.selectable_value(&mut m.action, RuleAction::Block, "BLOCK");
                    ui.selectable_value(&mut m.action, RuleAction::Allow, "ALLOW");
                });

                cols[1].label(egui::RichText::new("Direction").size(11.0).color(p.text_muted));
                cols[1].horizontal(|ui| {
                    ui.selectable_value(&mut m.direction, RuleDirection::Outbound, "Out");
                    ui.selectable_value(&mut m.direction, RuleDirection::Inbound, "In");
                    ui.selectable_value(&mut m.direction, RuleDirection::Both, "Both");
                });
            });

            ui.add_space(6.0);

            ui.columns(2, |cols| {
                cols[0].label(egui::RichText::new("Protocol").size(11.0).color(p.text_muted));
                cols[0].horizontal(|ui| {
                    ui.selectable_value(&mut m.protocol, RuleProtocol::Any, "ANY");
                    ui.selectable_value(&mut m.protocol, RuleProtocol::Tcp, "TCP");
                    ui.selectable_value(&mut m.protocol, RuleProtocol::Udp, "UDP");
                    ui.selectable_value(&mut m.protocol, RuleProtocol::Icmp, "ICMP");
                });

                cols[1].label(
                    egui::RichText::new("Remote Port / Range (optional)")
                        .size(11.0)
                        .color(p.text_muted),
                );
                cols[1].add(
                    egui::TextEdit::singleline(&mut m.port_spec)
                        .hint_text("e.g. 443  or  8000-8080")
                        .desired_width(180.0),
                );
            });

            ui.add_space(8.0);
            ui.separator();

            // 6. Lifetime: Permanent vs Temporary TTL presets
            ui.label(egui::RichText::new("Rule Duration").size(11.0).color(p.text_muted));
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut m.temporary,
                    false,
                    "Permanent (survives reboot)",
                );
                ui.selectable_value(
                    &mut m.temporary,
                    true,
                    "Temporary (auto-unblock timer)",
                );
            });
            if m.temporary {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for (lbl, secs) in [
                        ("1m", 60u64),
                        ("5m", 300),
                        ("15m", 900),
                        ("30m", 1800),
                        ("1h", 3600),
                        ("4h", 14400),
                        ("12h", 43200),
                        ("24h", 86400),
                    ] {
                        let sel = m.ttl_seconds == secs;
                        if ui.selectable_label(sel, lbl).clicked() {
                            m.ttl_seconds = secs;
                        }
                    }
                    ui.add(
                        egui::DragValue::new(&mut m.ttl_seconds)
                            .range(10..=604_800)
                            .speed(10)
                            .suffix(" s"),
                    );
                });
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Note:").size(11.0).color(p.text_muted));
                ui.add(
                    egui::TextEdit::singleline(&mut m.note)
                        .hint_text("Optional reason / description")
                        .desired_width(430.0),
                );
            });

            if m.action == RuleAction::Block {
                ui.checkbox(
                    &mut m.kill_existing,
                    "Immediately terminate existing matching TCP connections",
                );
            }

            if let Some(ref err) = m.validation_error {
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(with_alpha(p.red, if p.is_light { 18 } else { 30 }))
                    .stroke(Stroke::new(1.0_f32, p.red))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(6.0)
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(err).color(p.text).size(11.0));
                    });
            }

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    close_now = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let save_col = if m.action == RuleAction::Block {
                        p.red
                    } else {
                        p.green
                    };
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(if m.editing_id.is_some() {
                                    "Save Changes"
                                } else {
                                    "Apply Rule"
                                })
                                .color(crate::ui::theme::best_text_on(save_col))
                                .strong(),
                            )
                            .fill(save_col),
                        )
                        .clicked()
                    {
                        match build_rule_from_modal(m, hub) {
                            Ok(rule) => {
                                hub.send(HubCommand::UpsertRule {
                                    rule,
                                    kill_existing: m.kill_existing,
                                });
                                close_now = true;
                            }
                            Err(err) => {
                                m.validation_error = Some(err);
                            }
                        }
                    }
                });
            });
        });

    if close_now {
        m.open = false;
        m.validation_error = None;
    }
}

fn build_rule_from_modal(m: &RuleEditorModal, hub: &TelemetryHub) -> Result<AccessRule, String> {
    let (port_start, port_end) = parse_port_spec(&m.port_spec)?;
    let (proc_path, proc_name) = match m.scope {
        RuleScopeKind::GlobalIp | RuleScopeKind::GlobalDomain => ("*".to_string(), "*".to_string()),
        _ => {
            let p = m.process_path.trim().to_string();
            if p.is_empty() || p == "*" {
                return Err("Please enter an executable path or process name.".to_string());
            }
            let n = if m.process_name.trim().is_empty() {
                crate::core::rule_engine::basename_of(&p)
            } else {
                m.process_name.trim().to_string()
            };
            (p, n)
        }
    };

    let remote_ip = match m.scope {
        RuleScopeKind::AppAndIp | RuleScopeKind::GlobalIp => {
            let s = m.remote_ip.trim();
            if s.is_empty() {
                return Err("Please specify a remote IPv4/IPv6 address or CIDR.".to_string());
            }
            let parsed = IpTarget::parse(s)?;
            Some(parsed.to_canonical())
        }
        _ => None,
    };

    let remote_domain = match m.scope {
        RuleScopeKind::AppAndDomain | RuleScopeKind::GlobalDomain => {
            let trimmed = m.remote_domain.trim();
            if trimmed.is_empty() {
                return Err("Please specify a remote domain name.".to_string());
            }
            // Preserve escape case (e.g. `\D`, `\S`) inside `/regex/` patterns.
            if trimmed.starts_with('/') {
                Some(trimmed.to_string())
            } else {
                Some(trimmed.to_lowercase())
            }
        }
        _ => None,
    };

    let now = current_timestamp_ms();
    let rule = AccessRule {
        rule_id: m.editing_id.unwrap_or_else(|| hub.next_rule_id()),
        process_path: proc_path,
        process_name: proc_name,
        remote_ip,
        remote_domain,
        remote_port: port_start,
        remote_port_end: port_end,
        protocol: m.protocol,
        action: m.action,
        direction: m.direction,
        enabled: m.enabled,
        temporary: m.temporary,
        ttl_seconds: if m.temporary { m.ttl_seconds.max(10) } else { 0 },
        created_at: now,
        expires_at: if m.temporary {
            Some(now.saturating_add(m.ttl_seconds.max(10).saturating_mul(1000)))
        } else {
            None
        },
        note: m.note.trim().to_string(),
    };
    rule.validate()?;
    Ok(rule)
}

fn parse_port_spec(raw: &str) -> Result<(Option<u16>, Option<u16>), String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok((None, None));
    }
    if let Some((a, b)) = t.split_once('-') {
        let s: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("Invalid start port: '{a}'"))?;
        let e: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("Invalid end port: '{b}'"))?;
        if e < s {
            return Err(format!("Port range end ({e}) < start ({s})"));
        }
        Ok((Some(s), Some(e)))
    } else {
        let p: u16 = t
            .parse()
            .map_err(|_| format!("Invalid port number: '{t}'"))?;
        Ok((Some(p), None))
    }
}
