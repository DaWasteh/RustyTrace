/// Web Traffic Widget — table display with domain/protocol filtering
/// Phase 6: Bidirectional sync with FlowTable and RuleTable
use crate::core::WebFlow;
use crate::ui::theme;
use eframe::egui;

/// Web traffic widget state
pub struct WebTrafficWidget {
    flows: Vec<WebFlow>,
    domain_filter: String,
    protocol_filter: String,
    selected_flow_id: Option<u64>,
    pid_filter: Option<u32>,
    show_only_encrypted: bool,
    show_only_http: bool,
    /// Callbacks for bidirectional sync (Phase 6)
    on_pid_filter_changed: Option<Box<dyn FnMut(Option<u32>)>>,
    on_rule_filter_changed: Option<Box<dyn FnMut(Option<u32>)>>,
}

impl WebTrafficWidget {
    pub fn new() -> Self {
        Self {
            flows: Vec::new(),
            domain_filter: String::new(),
            protocol_filter: String::new(),
            selected_flow_id: None,
            pid_filter: None,
            show_only_encrypted: false,
            show_only_http: false,
            on_pid_filter_changed: None,
            on_rule_filter_changed: None,
        }
    }

    /// Set callback for PID filter changes (Phase 6: bidirectional sync)
    pub fn set_pid_filter_callback(&mut self, callback: impl FnMut(Option<u32>) + 'static) {
        self.on_pid_filter_changed = Some(Box::new(callback));
    }

    /// Set PID filter directly (for sync from other widgets)
    pub fn set_pid_filter(&mut self, pid: Option<u32>) {
        self.pid_filter = pid;
        // Phase 6: If PID filter is set, find matching process and trigger callbacks
        if let Some(pid) = pid {
            if let Some(ref mut callback) = self.on_pid_filter_changed {
                callback(Some(pid));
            }
            // Find matching rule for this PID
            let proc_name = crate::core::resolve_process_name(pid).to_lowercase();
            let matching_rule_id: Option<u32> = crate::core::get_rule_set()
                .get_rules()
                .into_iter()
                .filter(|r| r.enabled)
                .find(|r| proc_name.contains(&r.process_path.to_lowercase()))
                .map(|r| r.rule_id);
            if let Some(ref mut callback) = self.on_rule_filter_changed {
                callback(matching_rule_id);
            }
        } else {
            if let Some(ref mut callback) = self.on_pid_filter_changed {
                callback(None);
            }
            if let Some(ref mut callback) = self.on_rule_filter_changed {
                callback(None);
            }
        }
    }

    /// Set callback for rule filter changes (Phase 6: bidirectional sync)
    pub fn set_rule_filter_callback(&mut self, callback: impl FnMut(Option<u32>) + 'static) {
        self.on_rule_filter_changed = Some(Box::new(callback));
    }

    pub fn update_flows(&mut self, flows: Vec<WebFlow>) {
        self.flows = flows;
    }

    /// Get filtered flows
    fn filtered_flows(&self) -> Vec<&WebFlow> {
        self.flows
            .iter()
            .filter(|f| {
                if let Some(pid) = self.pid_filter {
                    if f.process_pid != pid {
                        return false;
                    }
                }

                // Domain filter
                if !self.domain_filter.is_empty() {
                    let host_match = f
                        .host
                        .to_lowercase()
                        .contains(&self.domain_filter.to_lowercase());
                    let sni_match = f.tls_handshake.as_ref().map_or(false, |t| {
                        t.server_name
                            .to_lowercase()
                            .contains(&self.domain_filter.to_lowercase())
                    });
                    if !host_match && !sni_match {
                        return false;
                    }
                }

                // Protocol filter
                if !self.protocol_filter.is_empty() {
                    let proto_str = f.protocol.to_string().to_lowercase();
                    let filter_str = self.protocol_filter.to_lowercase();
                    if !proto_str.contains(&filter_str) {
                        return false;
                    }
                }

                // Encrypted only
                if self.show_only_encrypted && !f.is_encrypted {
                    return false;
                }

                // HTTP only (unencrypted)
                if self.show_only_http && f.is_encrypted {
                    return false;
                }

                true
            })
            .collect()
    }

    /// Get web traffic statistics
    fn statistics(&self) -> (usize, usize, usize, usize, usize) {
        let total = self.flows.len();
        let encrypted = self.flows.iter().filter(|f| f.is_encrypted).count();
        let http = self
            .flows
            .iter()
            .filter(|f| f.protocol == crate::types::WebProtocolType::Http)
            .count();
        let https = self
            .flows
            .iter()
            .filter(|f| f.protocol == crate::types::WebProtocolType::Https)
            .count();
        let websocket = self
            .flows
            .iter()
            .filter(|f| f.protocol == crate::types::WebProtocolType::WebSocket)
            .count();
        (total, encrypted, http, https, websocket)
    }

    /// Unique domains for filter dropdown
    fn unique_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .flows
            .iter()
            .filter_map(|f| {
                if !f.host.is_empty() {
                    Some(f.host.clone())
                } else if let Some(ref tls) = f.tls_handshake {
                    if !tls.server_name.is_empty() {
                        Some(tls.server_name.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect();
        domains.sort();
        domains.dedup();
        domains
    }

    pub fn draw(&mut self, ui: &mut egui::Ui) {
        // ── Statistics bar ───────────────────────────────────────────────
        let (total, encrypted, http, https, websocket) = self.statistics();
        ui.horizontal(|ui| {
            ui.label("📊 Total: ");
            ui.colored_label(egui::Color32::WHITE, format!("{}", total));
            ui.separator();
            ui.label("🔒 Encrypted: ");
            ui.colored_label(egui::Color32::LIGHT_GREEN, format!("{}", encrypted));
            ui.separator();
            ui.label("🌐 HTTP: ");
            ui.colored_label(egui::Color32::YELLOW, format!("{}", http));
            ui.separator();
            ui.label("🔐 HTTPS: ");
            ui.colored_label(egui::Color32::LIGHT_BLUE, format!("{}", https));
            if websocket > 0 {
                ui.separator();
                ui.label("⚡ WS: ");
                ui.colored_label(
                    egui::Color32::from_rgb(255, 100, 255),
                    format!("{}", websocket),
                );
            }
        });
        ui.separator();

        // ── Filters ─────────────────────────────────────────────────────
        ui.horizontal(|ui| {
            ui.label("🔍 Domain:");
            ui.text_edit_singleline(&mut self.domain_filter);

            // Domain dropdown
            let domains = self.unique_domains();
            if !domains.is_empty() {
                egui::ComboBox::from_id_salt("domain_combo")
                    .width(200.0)
                    .selected_text(self.domain_filter.clone())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.domain_filter, String::new(), "All");
                        for domain in &domains {
                            ui.selectable_value(&mut self.domain_filter, domain.clone(), domain);
                        }
                    });
            }

            ui.separator();

            ui.label("Proto:");
            egui::ComboBox::from_id_salt("proto_combo")
                .width(120.0)
                .selected_text(self.protocol_filter.clone())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.protocol_filter, String::new(), "All");
                    ui.selectable_value(&mut self.protocol_filter, "HTTP".into(), "HTTP");
                    ui.selectable_value(&mut self.protocol_filter, "HTTPS".into(), "HTTPS");
                    ui.selectable_value(&mut self.protocol_filter, "TLS".into(), "TLS Handshake");
                    ui.selectable_value(&mut self.protocol_filter, "WebSocket".into(), "WebSocket");
                    ui.selectable_value(&mut self.protocol_filter, "HTTP/3".into(), "HTTP/3");
                });

            ui.separator();

            ui.checkbox(&mut self.show_only_encrypted, "Encrypted only");
            ui.checkbox(&mut self.show_only_http, "HTTP only");

            if let Some(pid) = self.pid_filter {
                ui.separator();
                ui.label(format!("PID {}", pid));
                if ui.small_button("✕").clicked() {
                    self.set_pid_filter(None);
                }
            }
        });

        // ── Table ───────────────────────────────────────────────────────
        let selected_flow_id = self.selected_flow_id;
        // Clone filtered flows to owned data to avoid borrow conflicts with the scroll area closure
        let filtered_owned: Vec<WebFlow> = self
            .filtered_flows()
            .iter()
            .map(|f| (*f).clone())
            .collect();
        if filtered_owned.is_empty() {
            let msg = if !self.domain_filter.is_empty() || !self.protocol_filter.is_empty() {
                "No web traffic matches the current filters."
            } else {
                "No web traffic captured yet. TLS handshakes and HTTP requests will appear here."
            };
            // Wrap in scroll area with massive space to ensure it feels scrollable
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(200.0);
                    ui.vertical_centered(|ui| {
                        ui.colored_label(egui::Color32::YELLOW, msg);
                        ui.add_space(10.0);
                        ui.label(egui::RichText::new("Open a browser or app to see network flows.").small().color(theme::TEXT_MUTED));
                    });
                    ui.add_space(400.0);
                });
            return;
        }

        let entry_count = filtered_owned.len();

        // Use scroll area for the table
        egui::ScrollArea::vertical()
            .max_height(ui.available_height())
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Header row
                ui.horizontal(|ui| {
                    ui.strong("Domain / SNI").context_menu(|ui| {
                        ui.label("Column: Domain");
                    });
                    ui.label("Proto").context_menu(|ui| {
                        ui.label("Column: Protocol");
                    });
                    ui.label("Path").context_menu(|ui| {
                        ui.label("Column: Path");
                    });
                    ui.label("PID").context_menu(|ui| {
                        ui.label("Column: Process ID");
                    });
                    ui.label("Sent").context_menu(|ui| {
                        ui.label("Column: Bytes Sent");
                    });
                    ui.label("Recv").context_menu(|ui| {
                        ui.label("Column: Bytes Received");
                    });
                    ui.label("Time").context_menu(|ui| {
                        ui.label("Column: Timestamp");
                    });
                    ui.separator();
                    ui.label(format!("({} entries)", entry_count));
                });
                ui.separator();

                // Data rows - collect click results to avoid borrow conflicts
                let mut click_result: Option<(u64, Option<u32>)> = None;

                for flow in &filtered_owned {
            ui.add_space(2.0);
            let _is_selected = selected_flow_id == Some(flow.flow_id);

            // Domain / SNI
            let domain = if !flow.host.is_empty() {
                flow.host.clone()
            } else if let Some(ref tls) = flow.tls_handshake {
                if !tls.server_name.is_empty() {
                    tls.server_name.clone()
                } else {
                    "—".to_string()
                }
            } else {
                "—".to_string()
            };

            let proto_color = match flow.protocol {
                crate::types::WebProtocolType::Https => egui::Color32::LIGHT_BLUE,
                crate::types::WebProtocolType::Http => egui::Color32::YELLOW,
                crate::types::WebProtocolType::WebSocket => egui::Color32::from_rgb(255, 100, 255),
                crate::types::WebProtocolType::Http3 => egui::Color32::from_rgb(120, 220, 255),
                crate::types::WebProtocolType::TlsHandshake => {
                    egui::Color32::from_rgb(200, 200, 100)
                }
                _ => egui::Color32::GRAY,
            };

            let time_str = flow
                .start_time
                .map(|t| t.format("%H:%M:%S").to_string())
                .unwrap_or_default();

            let response = ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&domain).family(egui::FontFamily::Monospace));
                ui.label(egui::RichText::new(flow.protocol.to_string()).color(proto_color));
                let path_display = if flow.http_method.is_empty() {
                    if !flow.url.is_empty() {
                        flow.url.clone()
                    } else {
                        "—".to_string()
                    }
                } else {
                    format!("{} {}", flow.http_method, flow.url)
                };
                ui.label(egui::RichText::new(path_display).monospace());
                ui.label(
                    egui::RichText::new(format!("{} ({})", flow.process_name, flow.process_pid))
                        .monospace(),
                );
                ui.label(Self::format_bytes(flow.bytes_sent));
                ui.label(Self::format_bytes(flow.bytes_received));
                ui.label(time_str);
            });

            // Handle row click for selection - collect result to defer mutation
            if response.response.clicked() {
                // Find matching rule for this flow's process
                let matching_rule_id: Option<u32> = crate::core::get_rule_set()
                    .get_rules()
                    .into_iter()
                    .filter(|r| r.enabled)
                    .find(|r| {
                        flow.process_name
                            .to_lowercase()
                            .contains(&r.process_path.to_lowercase())
                            || flow
                                .process_path
                                .to_lowercase()
                                .contains(&r.process_path.to_lowercase())
                    })
                    .map(|r| r.rule_id);

                click_result = Some((flow.flow_id, matching_rule_id));
            }
        }

                // Phase 6: Apply click result after borrows are released
                if let Some((new_selected, matching_rule_id)) = click_result {
                    self.selected_flow_id = Some(new_selected);
                    if let Some(ref mut callback) = self.on_rule_filter_changed {
                        callback(matching_rule_id);
                    }
                }
            });
    }

    /// Format bytes to human-readable string
    fn format_bytes(bytes: u64) -> String {
        if bytes >= 1_048_576 {
            format!("{:.1} MB", bytes as f64 / 1_048_576.0)
        } else if bytes >= 1024 {
            format!("{:.1} KB", bytes as f64 / 1024.0)
        } else {
            format!("{} B", bytes)
        }
    }

    pub fn web_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn selected_flow_id(&self) -> Option<u64> {
        self.selected_flow_id
    }

    pub fn set_selected_flow_id(&mut self, id: Option<u64>) {
        self.selected_flow_id = id;
    }

    /// Get selected process name for syncing with other widgets
    pub fn selected_process_name(&self) -> String {
        self.selected_flow_id
            .and_then(|fid| {
                self.flows
                    .iter()
                    .find(|f| f.flow_id == fid)
                    .map(|f| f.process_name.clone())
            })
            .unwrap_or_default()
    }

    pub fn selected_process_pid(&self) -> Option<u32> {
        self.selected_flow_id.and_then(|fid| {
            self.flows
                .iter()
                .find(|f| f.flow_id == fid)
                .map(|f| f.process_pid)
        })
    }

    /// Get selected domain for syncing with other widgets
    pub fn selected_domain(&self) -> Option<String> {
        self.selected_flow_id.and_then(|fid| {
            self.flows.iter().find(|f| f.flow_id == fid).map(|f| {
                if !f.host.is_empty() {
                    f.host.clone()
                } else if let Some(ref tls) = f.tls_handshake {
                    tls.server_name.clone()
                } else {
                    String::new()
                }
            })
        })
    }
}

impl Default for WebTrafficWidget {
    fn default() -> Self {
        Self::new()
    }
}
