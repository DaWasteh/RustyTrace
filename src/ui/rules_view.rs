//! Firewall Rules Manager & Full Per-App / Per-IP / CIDR / Domain / Port Rule Editor Modal!
use crate::core::firewall::{EnforcementScope, EventSeverity, RuleEnforcementState};
use crate::core::rule_engine::{format_countdown, AccessRule, IpTarget};
use crate::telemetry::{HubCommand, TelemetryHub, TelemetrySnapshot};
use crate::types::{current_timestamp_ms, RuleAction, RuleDirection, RuleProtocol};
use crate::ui::charts::{badge_pill, format_time_hms, segmented_bar};
use crate::ui::theme::{mono, with_alpha, ThemePalette};
use crate::ui::traffic_graph::OpenRuleRequest;
use eframe::egui::{self, Color32, Rounding, Stroke, Vec2};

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

pub struct RulesViewState {
    pub search: String,
    pub filter_kind: RuleFilterKind,
    pub confirm_purge: bool,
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
            filter_kind: RuleFilterKind::All,
            confirm_purge: false,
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
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .hint_text("Filter rules by app, IP, domain, note...")
                .desired_width(240.0),
        );
        ui.separator();
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::All, "All");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::Permanent, "Permanent");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::Temporary, "Temporary");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::BlockOnly, "Block");
        ui.selectable_value(&mut state.filter_kind, RuleFilterKind::AllowOnly, "Allow");
    });

    ui.add_space(6.0);

    let q = state.search.trim().to_lowercase();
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
            kind_ok
                && (q.is_empty()
                || r.process_path.to_lowercase().contains(&q)
                || r.process_name.to_lowercase().contains(&q)
                || r.remote_ip
                    .as_deref()
                    .map(|s| s.to_lowercase().contains(&q))
                    .unwrap_or(false)
                || r.remote_domain
                    .as_deref()
                    .map(|s| s.to_lowercase().contains(&q))
                    .unwrap_or(false)
                || r.note.to_lowercase().contains(&q))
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
                    egui::RichText::new("Remote Domain (resolved IPs auto-synced into firewall)")
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut m.remote_domain)
                        .hint_text("e.g. telemetry.example.com  or  *.ads.net")
                        .desired_width(480.0),
                );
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
            let s = m.remote_domain.trim().to_lowercase();
            if s.is_empty() {
                return Err("Please specify a remote domain name.".to_string());
            }
            Some(s)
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
