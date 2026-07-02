use crate::core::{AccessRule, FlowProcessor, ProcessInfo, RuleEngine};
use crate::trace_file;
use crate::ui::flow_table::FlowTableWidget;
use crate::ui::process_table::ProcessTableWidget;
use crate::ui::rule_dialog::RuleDialogState;
use crate::ui::rule_table::RuleTableWidget;
use crate::ui::theme;
use crate::ui::web_traffic::WebTrafficWidget;
use crate::wfp::WFPBackend;

/// Shared state for WFP filter management (Phase 6: bidirectional sync)
struct WfpFilterManager {
    /// Track which filter_id belongs to which rule_id
    rule_to_filter: std::sync::Mutex<std::collections::HashMap<u32, u32>>,
}

/// Main Application State for egui
use eframe::egui;

/// Which view is currently shown in the central panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Flows,
    Processes,
    Web,
    Rules,
}

impl ActiveTab {
    fn title(self) -> &'static str {
        match self {
            ActiveTab::Flows => "Network Flows",
            ActiveTab::Processes => "Processes",
            ActiveTab::Web => "Web Traffic",
            ActiveTab::Rules => "Access Rules",
        }
    }
}

/// Main application state
pub struct RustyTraceApp {
    // UI state
    show_settings: bool,

    // Data
    flows: Vec<crate::core::NetworkFlow>,
    web_flows: Vec<crate::core::WebFlow>,
    processes: Vec<ProcessInfo>,
    wfp_status: WFPStatus,

    // Components
    rule_engine: RuleEngine,
    flow_processor: FlowProcessor,
    wfp_backend: WFPBackend,
    flow_table: FlowTableWidget,
    process_table: ProcessTableWidget,
    web_traffic: WebTrafficWidget,

    // UI controls
    refresh_interval: f32,
    max_display_flows: usize,
    settings_status: Option<String>,

    // Internal: track last refresh time for periodic updates
    last_refresh_time: std::time::Instant,
    // Track flow counter to detect new flows
    last_flow_count: u64,

    // Stats for the header bar
    total_flows_seen: u64,
    inbound_count: u64,
    outbound_count: u64,
    tcp_count: u64,
    udp_count: u64,
    icmp_count: u64,

    // Rule Engine UI
    rule_dialog: RuleDialogState,
    rule_table: RuleTableWidget,

    // Phase 6: WFP Filter Manager
    wfp_filter_manager: Option<WfpFilterManager>,
    /// Whether initialization is complete
    initialized: bool,

    // Trace file mode — true when loading a saved .rtrace file
    trace_mode: bool,
    /// Path of the loaded trace file (if in trace mode)
    trace_path: Option<std::path::PathBuf>,

    // ── Redesigned UI state ───────────────────────────────────────────
    /// Currently active view in the central panel.
    active_tab: ActiveTab,
    /// User-controlled UI zoom factor (1.0 = native). Persisted in config.
    ui_scale: f32,
    /// Show the Diagnostics collapsible.
    show_diagnostics: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WFPStatus {
    Initializing,
    Ready,
    Error(String),
    NoAdminRights,
}

impl std::fmt::Display for WFPStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WFPStatus::Initializing => write!(f, "Initializing..."),
            WFPStatus::Ready => write!(f, "Monitoring Ready"),
            WFPStatus::Error(e) => write!(f, "Error: {}", e),
            WFPStatus::NoAdminRights => write!(f, "Monitoring Ready (Admin needed for blocking)"),
        }
    }
}

impl RustyTraceApp {
    /// Create a new application instance
    ///
    /// `trace_file` is Some when opening a saved .rtrace file,
    /// and None for live monitoring mode.
    pub fn new(cc: &eframe::CreationContext<'_>, trace_file: Option<trace_file::TraceFile>) -> Self {
        Self::configure_visuals(&cc.egui_ctx);

        let in_trace_mode = trace_file.is_some();
        let trace_path = trace_file.as_ref().map(|_t| {
            // We don't have the original path stored, so we'll set it later
            // when the file is loaded
            std::path::PathBuf::from("trace")
        });

        tracing::info!("RustyTraceApp created (trace_mode={})", in_trace_mode);
        let config = crate::config::AppConfig::load().unwrap_or_default();

        let mut wfp = WFPBackend::new().unwrap_or_default();
        match wfp.initialize() {
            Ok(_) => tracing::info!("[UI] WFP backend initialized successfully"),
            Err(e) => tracing::error!("[UI] WFP backend init failed: {}", e),
        }

        tracing::info!(
            "[UI] Initial WFP state: initialized={}, admin={}, wfp_available={}",
            wfp.is_initialized(),
            wfp.has_admin_rights(),
            wfp.is_wfp_available()
        );

        let refresh_interval = (config.refresh_interval_ms as f32 / 1000.0).clamp(0.1, 5.0);
        let max_display_flows = config.max_flows_displayed.clamp(50, 1000);
        let ui_scale = config.ui_scale.clamp(0.6, 3.0);
        // Apply startup zoom so the very first frame already respects it.
        cc.egui_ctx.set_zoom_factor(ui_scale);
        let mut flow_table = FlowTableWidget::new();
        flow_table.set_max_rows(max_display_flows);

        // Pre-load trace flows if provided
        let initial_flows: Vec<crate::core::NetworkFlow> = if let Some(ref tf) = trace_file {
            tf.flows.clone()
        } else {
            Vec::new()
        };
        let flow_count = initial_flows.len();
        let inbound = initial_flows.iter().filter(|f| f.direction.contains("INBOUND")).count();
        let outbound = initial_flows.iter().filter(|f| f.direction.contains("OUTBOUND")).count();
        let tcp = initial_flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Tcp)).count();
        let udp = initial_flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Udp)).count();
        let icmp = initial_flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Icmp | crate::types::ProtocolType::IcmpV6)).count();

        Self {
            show_settings: false,
            flows: initial_flows,
            web_flows: Vec::new(),
            processes: Vec::new(),
            wfp_status: WFPStatus::Initializing,
            rule_engine: RuleEngine::global(),
            flow_processor: FlowProcessor::new(),
            wfp_backend: wfp,
            flow_table,
            process_table: ProcessTableWidget::new(),
            web_traffic: WebTrafficWidget::new(),
            refresh_interval,
            last_refresh_time: std::time::Instant::now(),
            last_flow_count: 0,
            max_display_flows,
            settings_status: None,
            total_flows_seen: flow_count as u64,
            inbound_count: inbound as u64,
            outbound_count: outbound as u64,
            tcp_count: tcp as u64,
            udp_count: udp as u64,
            icmp_count: icmp as u64,

            // Rule Engine UI
            rule_dialog: RuleDialogState::new(),
            rule_table: RuleTableWidget::new(),

            // Phase 6: WFP Filter Manager
            wfp_filter_manager: None,
            initialized: false,

            // Trace mode
            trace_mode: in_trace_mode,
            trace_path,

            // Redesigned UI
            active_tab: ActiveTab::Flows,
            ui_scale,
            show_diagnostics: false,
        }
    }

    fn configure_visuals(ctx: &egui::Context) {
        theme::apply(ctx);
    }

    fn status_colors(wfp_status: &WFPStatus) -> (egui::Color32, &'static str) {
        match wfp_status {
            WFPStatus::Initializing => (theme::YELLOW, "Initializing…"),
            WFPStatus::Ready => (theme::GREEN, "Monitoring ready"),
            WFPStatus::Error(_) => (theme::RED, "Error"),
            WFPStatus::NoAdminRights => (theme::CYAN, "Ready (no admin)"),
        }
    }

    // ── Trace File Operations ─────────────────────────────────────────

    /// Save current flows to a .rtrace file
    fn save_trace_dialog(&mut self, ctx: &egui::Context) {
        let save_path = trace_file::TraceFile::default_save_path();

        egui::Window::new("💾 Save Trace")
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.heading("Save Network Trace");
                ui.label(format!("Current flows: {}", self.flows.len()));

                ui.label("Description:");
                let mut desc = String::new();
                if let Some(status) = &self.settings_status {
                    desc = status.clone();
                }
                ui.text_edit_singleline(&mut desc);

                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        let mut tf = trace_file::TraceFile::new(&desc);
                        tf.add_flows(self.flows.clone());

                        match tf.save(&save_path) {
                            Ok(_) => {
                                self.settings_status = Some(format!("Trace saved to: {}", save_path.display()));
                                tracing::info!("Trace saved to: {}", save_path.display());
                            }
                            Err(e) => {
                                self.settings_status = Some(format!("Save failed: {}", e));
                                tracing::error!("Failed to save trace: {}", e);
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.settings_status = None;
                    }
                });
            });
    }

    /// Open a .rtrace file via file picker
    fn open_trace_dialog(&mut self, ctx: &egui::Context) {
        // Use a simple dialog since egui doesn't have native file picker
        egui::Window::new("📂 Open Trace")
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.heading("Open Network Trace");
                ui.label("Enter the path to a .rtrace file:");

                let mut path_str = String::new();
                if let Some(default) = trace_file::TraceFile::default_open_path() {
                    path_str = default.to_string_lossy().to_string();
                }
                ui.text_edit_singleline(&mut path_str);

                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Open").clicked() {
                        let path = std::path::PathBuf::from(path_str.trim());
                        if path.exists() {
                            match trace_file::TraceFile::load(&path) {
                                Ok(trace) => {
                                    // Reload app with trace data
                                    self.flows = trace.flows.clone();
                                    self.total_flows_seen = trace.flows.len() as u64;
                                    self.inbound_count = trace.flows.iter().filter(|f| f.direction.contains("INBOUND")).count() as u64;
                                    self.outbound_count = trace.flows.iter().filter(|f| f.direction.contains("OUTBOUND")).count() as u64;
                                    self.tcp_count = trace.flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Tcp)).count() as u64;
                                    self.udp_count = trace.flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Udp)).count() as u64;
                                    self.icmp_count = trace.flows.iter().filter(|f| matches!(f.protocol, crate::types::ProtocolType::Icmp | crate::types::ProtocolType::IcmpV6)).count() as u64;
                                    self.trace_mode = true;
                                    self.trace_path = Some(path.clone());
                                    self.settings_status = Some(format!("Loaded: {} ({} flows)", path.display(), trace.metadata.flow_count));
                                    self.flow_table.update_flows(self.flows.clone());
                                    tracing::info!("Loaded trace: {} ({} flows)", path.display(), trace.metadata.flow_count);
                                }
                                Err(e) => {
                                    self.settings_status = Some(format!("Load failed: {}", e));
                                    tracing::error!("Failed to load trace: {}", e);
                                }
                            }
                        } else {
                            self.settings_status = Some("File not found".to_string());
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        // nothing
                    }
                });
            });
    }

    /// Phase 6: Initialize WFP filter manager and load rules
    fn init_phase6(&mut self) {
        if self.initialized {
            return;
        }
        self.init_wfp_filter_manager();
        self.load_rules_from_disk();
        self.initialized = true;
        tracing::info!("[Phase 6] Initialization complete");
    }

    /// Phase 6: Initialize WFP filter manager
    fn init_wfp_filter_manager(&mut self) {
        let manager = WfpFilterManager {
            rule_to_filter: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        self.wfp_filter_manager = Some(manager);
        tracing::info!("[Phase 6] WFP filter manager initialized");
    }

    /// Phase 6: Load rules from disk and add to engine
    fn load_rules_from_disk(&mut self) {
        let store = crate::core::rule_store::get_rule_store();
        let rules = store.load();
        for rule in &rules {
            self.rule_engine.add_rule(rule.clone(), None);
        }
        // Update the rule table
        self.rule_table.update_rules(self.rule_engine.get_rules());
        // Sync rules to WFP backend for classify callback
        self.sync_rules_to_wfp();
        tracing::info!(
            "[Phase 6] Loaded {} rules from disk (WFP filters created on demand)",
            rules.len()
        );
    }

    /// Phase 6: Create WFP filter for a rule
    fn create_wfp_filter(&mut self, rule: &AccessRule) -> Option<u32> {
        if !self.wfp_backend.has_admin_rights() || !self.wfp_backend.is_wfp_available() {
            tracing::debug!("[Phase 6] WFP filters not available (no admin or WFP not available)");
            return None;
        }

        match self
            .wfp_backend
            .create_filter(&rule.process_path, rule.action)
        {
            Ok(filter_id) => {
                tracing::info!(
                    "[Phase 6] Created WFP filter #{} for rule #{} ({})",
                    filter_id,
                    rule.rule_id,
                    rule.process_path
                );
                // Track the mapping
                if let Some(ref manager) = self.wfp_filter_manager {
                    manager
                        .rule_to_filter
                        .lock()
                        .unwrap()
                        .insert(rule.rule_id, filter_id);
                }
                Some(filter_id)
            }
            Err(e) => {
                tracing::error!(
                    "[Phase 6] Failed to create WFP filter for rule #{}: {}",
                    rule.rule_id,
                    e
                );
                None
            }
        }
    }

    /// Phase 6: Remove WFP filter for a rule
    fn remove_wfp_filter(&mut self, rule: &AccessRule) {
        if let Some(ref manager) = self.wfp_filter_manager {
            if let Some(filter_id) = manager.rule_to_filter.lock().unwrap().remove(&rule.rule_id) {
                if self.wfp_backend.has_admin_rights() {
                    if let Err(e) = self.wfp_backend.remove_filter(filter_id) {
                        tracing::error!(
                            "[Phase 6] Failed to remove WFP filter #{}: {}",
                            filter_id,
                            e
                        );
                    } else {
                        tracing::info!(
                            "[Phase 6] Removed WFP filter #{} for rule #{}",
                            filter_id,
                            rule.rule_id
                        );
                    }
                }
            }
        }
    }

    /// Phase 6: Sync rules from engine to WFP backend for classify callback
    fn sync_rules_to_wfp(&self) {
        let rules = self.rule_engine.get_rules();
        self.wfp_backend.update_rules(rules);
    }

    /// Phase 6: Save current rules to disk
    fn save_rules_to_disk(&self) {
        if let Err(e) = self.rule_engine.save_rules() {
            tracing::error!("[Phase 6] Failed to save rules: {}", e);
        }
    }

    /// Phase 6: Sync all widget states bidirectionally
    fn sync_widget_states(&mut self) {
        // Flow Table selection → Process Table + Web Traffic PID filter
        if let Some(flow_id) = self.flow_table.selected_flow_id() {
            if let Some(flow) = self.flows.iter().find(|f| f.flow_id == flow_id) {
                self.process_table.set_selected_pid(Some(flow.process_pid));
                self.web_traffic.set_pid_filter(Some(flow.process_pid));

                // Also set rule filter if a matching rule exists
                let matching_rule: Option<u32> = crate::core::get_rule_set()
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
                if let Some(rule_id) = matching_rule {
                    self.flow_table.set_rule_filter(Some(rule_id));
                    self.rule_table.set_selected_rule_id(Some(rule_id));
                }
            }
        }

        // Process Table selection → Flow Table + Web Traffic PID filter
        if let Some(pid) = self.process_table.selected_pid() {
            self.flow_table.set_pid_filter(Some(pid));
            self.web_traffic.set_pid_filter(Some(pid));

            // Also set rule filter if a matching rule exists
            let matching_rule: Option<u32> = crate::core::get_rule_set()
                .get_rules()
                .into_iter()
                .filter(|r| r.enabled)
                .find(|r| {
                    self.processes.iter().any(|p| {
                        p.pid == pid
                            && (p
                                .name
                                .to_lowercase()
                                .contains(&r.process_path.to_lowercase())
                                || p.path
                                    .to_lowercase()
                                    .contains(&r.process_path.to_lowercase()))
                    })
                })
                .map(|r| r.rule_id);
            if let Some(rule_id) = matching_rule {
                self.rule_table.set_selected_rule_id(Some(rule_id));
            }
        }

        // Web Traffic selection → Flow Table + Process Table PID filter
        if self.web_traffic.selected_flow_id().is_some() {
            if let Some(pid) = self.web_traffic.selected_process_pid() {
                self.flow_table.set_pid_filter(Some(pid));
                self.process_table.set_selected_pid(Some(pid));
            }
        }

        // Rule Table selection → Flow Table + Process Table + Web Traffic PID filter
        if let Some(rule_id) = self.rule_table.selected_rule_id() {
            if let Some(rule) = crate::core::get_rule_set()
                .get_rules()
                .into_iter()
                .find(|r| r.rule_id == rule_id)
            {
                // Find matching process PID
                let pid = self
                    .processes
                    .iter()
                    .find(|p| {
                        p.name
                            .to_lowercase()
                            .contains(&rule.process_path.to_lowercase())
                            || p.path
                                .to_lowercase()
                                .contains(&rule.process_path.to_lowercase())
                    })
                    .map(|p| p.pid);

                if let Some(pid) = pid {
                    self.flow_table.set_pid_filter(Some(pid));
                    self.process_table.set_selected_pid(Some(pid));
                    self.web_traffic.set_pid_filter(Some(pid));
                }

                // Set rule filter on flow table
                self.flow_table.set_rule_filter(Some(rule_id));
            }
        }
    }

    /// Phase 6: Sync rule table changes back to the RuleEngine
    fn sync_rule_table_to_engine(&mut self) {
        let table_rules = self.rule_table.rules().to_vec();
        let engine_rules = self.rule_engine.get_rules();

        // Check if rules have diverged
        if table_rules.len() != engine_rules.len()
            || !table_rules.iter().zip(&engine_rules).all(|(t, e)| {
                t.rule_id == e.rule_id && t.enabled == e.enabled && t.process_path == e.process_path
            })
        {
            tracing::debug!(
                "[Phase 6] Syncing {} rules from table to engine",
                table_rules.len()
            );

            // Remove WFP filters for rules being removed
            for engine_rule in &engine_rules {
                if !table_rules.iter().any(|t| t.rule_id == engine_rule.rule_id) {
                    self.remove_wfp_filter(engine_rule);
                }
            }

            // Clear engine and replace with table rules
            self.rule_engine.clear_rules();
            for rule in &table_rules {
                // Find the original WFP filter ID if it exists
                let filter_id = if let Some(ref manager) = self.wfp_filter_manager {
                    manager
                        .rule_to_filter
                        .lock()
                        .unwrap()
                        .get(&rule.rule_id)
                        .copied()
                } else {
                    None
                };

                if rule.enabled && filter_id.is_none() {
                    // Rule was added, create WFP filter
                    let fid = self.create_wfp_filter(rule);
                    self.rule_engine.add_rule(rule.clone(), fid);
                } else if rule.enabled {
                    // Rule was re-enabled, recreate WFP filter
                    self.remove_wfp_filter(rule);
                    let fid = self.create_wfp_filter(rule);
                    self.rule_engine.add_rule(rule.clone(), fid);
                } else {
                    // Rule is disabled, remove WFP filter
                    self.remove_wfp_filter(rule);
                    self.rule_engine.add_rule(rule.clone(), None);
                }
            }

            // Save rules to disk
            self.save_rules_to_disk();

            // Phase 6: Sync rules to WFP backend
            self.sync_rules_to_wfp();
        }
    }

    /// Update WFP status
    fn update_wfp_status(&mut self) {
        let initialized = self.wfp_backend.is_initialized();
        let has_admin = self.wfp_backend.has_admin_rights();
        tracing::debug!(
            "[UI] WFP status check: initialized={}, has_admin={}, current={:?}",
            initialized,
            has_admin,
            self.wfp_status
        );
        if initialized {
            if has_admin {
                self.wfp_status = WFPStatus::Ready;
            } else {
                self.wfp_status = WFPStatus::NoAdminRights;
            }
        }
    }

    /// Refresh process list
    fn refresh_processes(&mut self) {
        let procs = crate::core::enumerate_processes();
        tracing::info!("[UI] Refreshed processes: {} processes found", procs.len());
        self.processes = procs;
        // Also refresh the WFP process name cache
        self.wfp_backend.refresh_process_cache();
    }

    /// Pull new flows from WFP backend and process them
    fn refresh_flows(&mut self) {
        let wfp_flows = self.wfp_backend.get_flows();
        let current_count = wfp_flows.len() as u64;

        // Only process new flows (avoid re-processing)
        if current_count > self.last_flow_count {
            let new_flows = &wfp_flows[self.last_flow_count as usize..];
            let mut processed = 0;

            for flow in new_flows {
                self.flow_processor.process_flow_data(flow);
                processed += 1;
            }

            self.last_flow_count = current_count;
            tracing::info!(
                "[UI] Processed {} new flows (total: {})",
                processed,
                current_count
            );
        }

        // Update the display flows from the processor
        self.flows = self
            .flow_processor
            .get_flows()
            .iter()
            .map(|f| (*f).clone())
            .collect();

        // Update stats
        self.total_flows_seen = self.flow_processor.flow_count() as u64;
        self.inbound_count = self
            .flows
            .iter()
            .filter(|f| f.direction.contains("INBOUND"))
            .count() as u64;
        self.outbound_count = self
            .flows
            .iter()
            .filter(|f| f.direction.contains("OUTBOUND"))
            .count() as u64;
        self.tcp_count = self
            .flows
            .iter()
            .filter(|f| matches!(f.protocol, crate::types::ProtocolType::Tcp))
            .count() as u64;
        self.udp_count = self
            .flows
            .iter()
            .filter(|f| matches!(f.protocol, crate::types::ProtocolType::Udp))
            .count() as u64;
        self.icmp_count = self
            .flows
            .iter()
            .filter(|f| {
                matches!(
                    f.protocol,
                    crate::types::ProtocolType::Icmp | crate::types::ProtocolType::IcmpV6
                )
            })
            .count() as u64;

        // Update the flow table widget
        self.flow_table.update_flows(self.flows.clone());

        // Update web traffic widget.
        // Prefer payload/parser-derived WebFlow entries. If none are available
        // (common with the IP Helper polling fallback), synthesize web rows
        // directly from normal NetworkFlow metadata so the Web tab still works.
        self.web_flows = self
            .flow_processor
            .get_web_flows()
            .iter()
            .map(|f| (*f).clone())
            .collect();
        if self.web_flows.is_empty() {
            self.web_flows = Self::synthesize_web_flows_from_network(&self.flows);
        }
        self.web_traffic.update_flows(self.web_flows.clone());

        // Update process table with current processes + flow aggregation
        self.process_table
            .update(self.processes.clone(), &self.flows);

        // Update rule table (only if engine rules differ from table rules)
        let engine_rules = self.rule_engine.get_rules();
        let table_rules = self.rule_table.rules().to_vec();
        let rules_changed = engine_rules.len() != table_rules.len()
            || !engine_rules.iter().zip(&table_rules).all(|(e, t)| {
                e.rule_id == t.rule_id && e.enabled == t.enabled && e.process_path == t.process_path
            });
        if rules_changed {
            self.rule_table.update_rules(engine_rules);
        }

        // Sync selected flow PID → process table highlight
        if let Some(flow_id) = self.flow_table.selected_flow_id() {
            if let Some(flow) = self.flows.iter().find(|f| f.flow_id == flow_id) {
                self.process_table.set_selected_pid(Some(flow.process_pid));
            } else {
                self.process_table.set_selected_pid(None);
            }
        }

        // Phase 6: Sync flow PID filter → web traffic
        if let Some(pid) = self.flow_table.pid_filter() {
            self.web_traffic.set_pid_filter(Some(pid));
        } else if let Some(pid) = self.process_table.selected_pid() {
            self.web_traffic.set_pid_filter(Some(pid));
        } else {
            self.web_traffic.set_pid_filter(None);
        }

        // Phase 6: Sync rules to WFP backend for classify callback
        self.sync_rules_to_wfp();
    }

    /// Draw the live flow statistics bar (compact chips).
    fn draw_flow_stats_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            theme::chip(ui, "IN", &self.inbound_count.to_string(), theme::CYAN);
            theme::chip(ui, "OUT", &self.outbound_count.to_string(), theme::GREEN);
            ui.separator();
            theme::chip(ui, "TCP", &self.tcp_count.to_string(), theme::GREEN);
            theme::chip(ui, "UDP", &self.udp_count.to_string(), theme::ACCENT);
            theme::chip(ui, "ICMP", &self.icmp_count.to_string(), theme::YELLOW);
        });
    }

    /// Main update loop
    fn update_ui(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Phase 6: Initialize on first frame
        self.init_phase6();

        // Update WFP status every frame (cheap check)
        self.update_wfp_status();

        // Periodic refresh based on refresh_interval
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refresh_time).as_secs_f32();
        if elapsed >= self.refresh_interval {
            self.refresh_processes();
            self.refresh_flows();
            self.last_refresh_time = now;
            ctx.request_repaint();
        }

        // Phase 6: Bidirectional sync between all widgets
        self.sync_widget_states();

        // ── Zoom / scaling (Ctrl + = / − / 0, Ctrl+Scroll) ──────────────
        self.handle_zoom_input(ctx);
        // Apply current scale every frame (no-op when unchanged).
        ctx.set_zoom_factor(self.ui_scale);

        // ── Top bar: menus (left) + status & zoom (right) ───────────────
        // Scale height with zoom to prevent text overlap
        let top_bar_h = (34.0 * self.ui_scale).max(34.0).min(56.0);
        egui::TopBottomPanel::top("top_bar")
            .exact_height(top_bar_h)
            .show(ctx, |ui| {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.menu_button("File", |ui| {
                        if !self.trace_mode
                            && ui.button("💾  Save Trace…").clicked()
                        {
                            self.save_trace_dialog(ctx);
                            ui.close_menu();
                        }
                        if ui.button("📂  Open Trace…").clicked() {
                            self.open_trace_dialog(ctx);
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("⎋  Exit").clicked() {
                            std::process::exit(0);
                        }
                    });
                    ui.menu_button("Rules", |ui| {
                        if ui.button("➕  Add Rule").clicked() {
                            self.rule_dialog.open_dialog();
                            ui.close_menu();
                        }
                        if ui.button("🗑  Clear All Rules").clicked() {
                            let rules = self.rule_engine.get_rules();
                            for rule in &rules {
                                self.remove_wfp_filter(rule);
                            }
                            self.rule_engine.clear_rules();
                            self.flow_table.clear_rule_filter();
                            self.rule_table.set_selected_rule_id(None);
                            self.save_rules_to_disk();
                            self.sync_rules_to_wfp();
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("🧹  Clear All Data").clicked() {
                            let rules = self.rule_engine.get_rules();
                            for rule in &rules {
                                self.remove_wfp_filter(rule);
                            }
                            self.rule_engine.clear_rules();
                            self.flow_processor.clear();
                            self.wfp_backend.clear_flows();
                            self.last_flow_count = 0;
                            self.flows.clear();
                            self.web_flows.clear();
                            self.web_traffic.update_flows(Vec::new());
                            self.flow_table.clear_pid_filter();
                            self.flow_table.clear_rule_filter();
                            self.process_table.set_selected_pid(None);
                            self.rule_table.set_selected_rule_id(None);
                            self.save_rules_to_disk();
                            self.sync_rules_to_wfp();
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("View", |ui| {
                        ui.checkbox(&mut self.show_diagnostics, "Show Diagnostics");
                        if ui.button("Reset Zoom  (Ctrl+0)").clicked() {
                            self.ui_scale = 1.0;
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("⚙  Settings…").clicked() {
                            self.show_settings = !self.show_settings;
                            ui.close_menu();
                        }
                    });

                    // Right-aligned status + zoom controls
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot_color, status_text) = Self::status_colors(&self.wfp_status);
                        let full = format!("{}", self.wfp_status);
                        draw_status_pill(ui, dot_color, status_text, &full);

                        ui.separator();

                        if ui
                            .add(egui::Button::new("＋").frame(false))
                            .on_hover_text("Zoom in  (Ctrl +)")
                            .clicked()
                        {
                            self.ui_scale = (self.ui_scale + 0.1).min(3.0);
                        }
                        ui.label(
                            egui::RichText::new(format!("{:.0}%", self.ui_scale * 100.0))
                                .color(theme::TEXT_MUTED)
                                .monospace(),
                        );
                        if ui
                            .add(egui::Button::new("－").frame(false))
                            .on_hover_text("Zoom out  (Ctrl −)")
                            .clicked()
                        {
                            self.ui_scale = (self.ui_scale - 0.1).max(0.6);
                        }
                    });
                });
            });

        // ── Metrics bar: live chips ─────────────────────────────────────
        // Scale height with zoom to prevent chip overlap
        let metrics_h = (60.0 * self.ui_scale).max(60.0).min(90.0);
        egui::TopBottomPanel::top("metrics_bar")
            .exact_height(metrics_h)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    theme::chip(
                        ui,
                        "Flows",
                        &self.total_flows_seen.to_string(),
                        theme::ACCENT,
                    );
                    theme::chip(
                        ui,
                        "Processes",
                        &self.processes.len().to_string(),
                        theme::GREEN,
                    );
                    theme::chip(
                        ui,
                        "Web",
                        &self.web_traffic.web_flow_count().to_string(),
                        theme::CYAN,
                    );
                    theme::chip(
                        ui,
                        "Rules",
                        &self.rule_table.rule_count().to_string(),
                        theme::ORANGE,
                    );
                    ui.separator();
                    self.draw_flow_stats_bar(ui);
                });
            });

        // ── Left navigation sidebar ─────────────────────────────────────
        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(170.0)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new("🦀  RustyTrace")
                                .strong()
                                .color(theme::TEXT)
                                .size(16.0),
                        ),
                    );
                    ui.add_space(2.0 * self.ui_scale);
                    ui.label(
                        egui::RichText::new("Network Monitor")
                            .color(theme::TEXT_MUTED)
                            .size(11.0),
                    );
                });
                ui.add_space(14.0);
                ui.separator();
                ui.add_space(6.0);

                ui.vertical(|ui| {
                    let active_flows = self.active_tab == ActiveTab::Flows;
                    let active_procs = self.active_tab == ActiveTab::Processes;
                    let active_web = self.active_tab == ActiveTab::Web;
                    let active_rules = self.active_tab == ActiveTab::Rules;
                    ui.selectable_value(
                        &mut self.active_tab,
                        ActiveTab::Flows,
                        nav_label("📊", "Flows", active_flows),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        ActiveTab::Processes,
                        nav_label("⚙", "Processes", active_procs),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        ActiveTab::Web,
                        nav_label("🌐", "Web Traffic", active_web),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        ActiveTab::Rules,
                        nav_label("🛡", "Access Rules", active_rules),
                    );
                });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(4.0);
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("⚙  Settings").color(theme::TEXT_MUTED),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        self.show_settings = !self.show_settings;
                    }
                    ui.checkbox(&mut self.show_diagnostics, "Diagnostics");
                    ui.label(
                        egui::RichText::new(format!("Zoom  {:.0}%", self.ui_scale * 100.0))
                            .small()
                            .color(theme::TEXT_DIM),
                    );
                    ui.add_space(4.0);
                });
            });

        // ── Central panel: active view ──────────────────────────────────
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.show_diagnostics {
                ui.collapsing("🔧 Diagnostics", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!(
                            "init={} admin={} wfp={} captured={} processed={}",
                            self.wfp_backend.is_initialized(),
                            self.wfp_backend.has_admin_rights(),
                            self.wfp_backend.is_wfp_available(),
                            self.wfp_backend.flow_count(),
                            self.flow_processor.flow_count(),
                        ));
                    });
                });
                ui.separator();
            }

            ui.add_space(2.0);
            ui.heading(
                egui::RichText::new(self.active_tab.title())
                    .color(theme::TEXT)
                    .size(18.0),
            );
            ui.add_space(4.0);

            match self.active_tab {
                ActiveTab::Flows => self.render_flows_tab(ui),
                ActiveTab::Processes => self.render_processes_tab(ui),
                ActiveTab::Web => self.render_web_tab(ui),
                ActiveTab::Rules => self.render_rules_tab(ui),
            }
        });

        // Settings window
        if self.show_settings {
            egui::Window::new("⚙  Settings")
                .open(&mut self.show_settings)
                .resizable(false)
                .collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Slider::new(&mut self.refresh_interval, 0.1..=5.0)
                            .text("Refresh (s)"),
                    );
                    ui.add(
                        egui::Slider::new(&mut self.max_display_flows, 50..=1000)
                            .text("Max flows"),
                    );
                    self.flow_table.set_max_rows(self.max_display_flows);

                    ui.separator();
                    ui.add(
                        egui::Slider::new(&mut self.ui_scale, 0.6..=3.0)
                            .text("UI zoom")
                            .suffix("×"),
                    );
                    ui.label(
                        egui::RichText::new("Tipp: Ctrl + / − / 0 oder Ctrl+Mausrad")
                            .small()
                            .color(theme::TEXT_MUTED),
                    );

                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() {
                            let mut config = crate::config::AppConfig::load().unwrap_or_default();
                            config.refresh_interval_ms =
                                (self.refresh_interval * 1000.0).round() as u64;
                            config.max_flows_displayed = self.max_display_flows;
                            config.ui_scale = self.ui_scale;
                            match config.save() {
                                Ok(_) => {
                                    self.settings_status = Some("Settings saved.".to_string())
                                }
                                Err(e) => {
                                    self.settings_status = Some(format!("Save failed: {}", e))
                                }
                            }
                        }
                        if ui.button("Reset Zoom").clicked() {
                            self.ui_scale = 1.0;
                        }
                    });
                    if let Some(status) = &self.settings_status {
                        ui.colored_label(theme::GREEN, status);
                    }
                });
        }

        // Rule Dialog
        let dialog_open = self.rule_dialog.open;
        if dialog_open {
            crate::ui::rule_dialog::draw_rule_dialog(
                ctx,
                &mut self.rule_dialog,
                |_, _, _, _, _| {},
            );
        }

        // Process pending rule save
        if let Some((process_path, action, direction, temporary, ttl)) =
            self.rule_dialog.take_pending_save()
        {
            let next_id = if self.rule_engine.get_rules().is_empty() {
                0
            } else {
                self.rule_engine
                    .get_rules()
                    .iter()
                    .map(|r| r.rule_id)
                    .max()
                    .unwrap_or(0)
                    + 1
            };

            let mut rule = crate::core::AccessRule::new_with_direction(
                next_id,
                &process_path,
                action,
                direction,
            );
            if temporary {
                rule.temporary = true;
                rule.ttl_seconds = ttl;
            }

            let filter_id = self.create_wfp_filter(&rule);
            self.rule_engine.add_rule(rule.clone(), filter_id);
            tracing::info!(
                "[Rules] Added rule #{}: {} {} for '{}' (WFP filter: {:?})",
                next_id,
                action,
                direction,
                process_path,
                filter_id
            );
            self.save_rules_to_disk();
            self.sync_rules_to_wfp();
            self.rule_table.update_rules(self.rule_engine.get_rules());
        }
    }

    /// Handle Ctrl + = / − / 0 and Ctrl+scroll wheel for zoom.
    fn handle_zoom_input(&mut self, ctx: &egui::Context) {
        let (zin, zout, zreset, ctrl_scroll) = ctx.input(|i| {
            let mods = i.modifiers;
            let zin = mods.ctrl
                && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals));
            let zout = mods.ctrl && i.key_pressed(egui::Key::Minus);
            let zreset = mods.ctrl && i.key_pressed(egui::Key::Num0);
            let scroll = if mods.ctrl { i.smooth_scroll_delta.y } else { 0.0 };
            (zin, zout, zreset, scroll)
        });

        let mut changed = false;
        if zin {
            self.ui_scale = (self.ui_scale + 0.1).min(3.0);
            changed = true;
        }
        if zout {
            self.ui_scale = (self.ui_scale - 0.1).max(0.6);
            changed = true;
        }
        if zreset {
            self.ui_scale = 1.0;
            changed = true;
        }
        if ctrl_scroll.abs() > 0.0 {
            self.ui_scale = (self.ui_scale + ctrl_scroll * 0.01).clamp(0.6, 3.0);
            changed = true;
        }
        if changed {
            ctx.set_zoom_factor(self.ui_scale);
        }
    }

    fn render_flows_tab(&mut self, ui: &mut egui::Ui) {
        if self.flows.is_empty() {
            if self.total_flows_seen == 0 && self.wfp_status == WFPStatus::NoAdminRights {
                empty_hint(
                    ui,
                    theme::YELLOW,
                    "Monitoring läuft per Windows-IP-Helper",
                    "Starte als Administrator, damit Regeln auch wirklich blockieren.",
                );
            } else if self.total_flows_seen == 0 && self.wfp_status == WFPStatus::Ready {
                empty_hint(
                    ui,
                    theme::GREEN,
                    "Monitoring ist aktiv",
                    "Neue TCP-Verbindungen erscheinen hier automatisch.",
                );
            } else if self.total_flows_seen == 0 {
                empty_hint(ui, theme::TEXT_MUTED, "Waiting for flows…", "");
            } else {
                empty_hint(
                    ui,
                    theme::YELLOW,
                    "All flows filtered out",
                    "Prüfe die aktiven Filter (PID / Regel).",
                );
            }
            return;
        }

        self.flow_table.draw(ui);

        if let Some(flow_id) = self.flow_table.selected_flow_id() {
            if let Some(flow) = self.flows.iter().find(|f| f.flow_id == flow_id) {
                self.process_table.set_selected_pid(Some(flow.process_pid));
            } else {
                self.process_table.set_selected_pid(None);
            }
        }
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        if self.processes.is_empty() {
            empty_hint(
                ui,
                theme::YELLOW,
                "No processes found",
                "Prozesse erscheinen nach dem ersten Refresh.",
            );
            return;
        }

        self.process_table.draw(ui);

        if let Some(pid) = self.process_table.selected_pid() {
            self.flow_table.set_pid_filter(Some(pid));
        } else {
            self.flow_table.set_pid_filter(None);
        }
    }

    fn render_web_tab(&mut self, ui: &mut egui::Ui) {
        // ── Diagnostics Bar ───────────────────────────────────────────────
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("📡 Diagnostics:").strong().small());
            ui.separator();
            ui.label(format!("Backend: {}", self.wfp_backend.flow_count()));
            ui.separator();
            ui.label(format!("Processed: {}", self.flow_processor.flow_count()));
            ui.separator();
            ui.label(format!("Web Flows: {}", self.web_traffic.web_flow_count()));
        });
        ui.add_space(8.0);

        // Always call draw() to let the widget handle empty states and scrolling
        self.web_traffic.draw(ui);
    }

    fn render_rules_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("➕  Add Rule").clicked() {
                self.rule_dialog.open_dialog();
            }
        });
        ui.add_space(4.0);

        if self.rule_table.rule_count() == 0 {
            empty_hint(
                ui,
                theme::TEXT_MUTED,
                "No access rules defined",
                "Regeln erlauben es, Netzwerk-Traffic für bestimmte Prozesse zu blocken oder zu erlauben.",
            );
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                if ui.button("➕  Add First Rule").clicked() {
                    self.rule_dialog.open_dialog();
                }
            });
            return;
        }

        self.rule_table.draw(ui);
        self.sync_rule_table_to_engine();
    }
}

/// Sidebar nav label with icon + title.
fn nav_label(icon: &str, label: &str, active: bool) -> egui::RichText {
    let txt = format!("{icon}  {label}");
    if active {
        egui::RichText::new(txt).strong().color(theme::ACCENT).size(14.0)
    } else {
        egui::RichText::new(txt).color(theme::TEXT_MUTED).size(14.0)
    }
}

/// Small rounded status pill with a colored dot + short text + tooltip.
fn draw_status_pill(ui: &mut egui::Ui, color: egui::Color32, short: &str, full: &str) {
    let galley = egui::WidgetText::from(short)
        .color(theme::TEXT)
        .into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::FontId::proportional(12.0));
    let pad_x = 9.0;
    let pad_y = 4.0;
    let dot = 7.0;
    let desired = egui::vec2(
        galley.size().x + dot + 8.0 + pad_x * 2.0,
        galley.size().y + pad_y * 2.0,
    );
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let rounding = egui::Rounding::same(10.0);
    ui.painter()
        .rect_filled(rect, rounding, theme::CARD);
    ui.painter()
        .rect_stroke(rect.shrink(0.5), rounding, egui::Stroke::new(1.0, theme::BORDER));
    let cy = rect.center().y;
    ui.painter()
        .circle_filled(egui::pos2(rect.min.x + pad_x + dot / 2.0, cy), dot / 2.0, color);
    let text_pos = egui::pos2(rect.min.x + pad_x + dot + 8.0, rect.min.y + pad_y);
    ui.painter().galley(text_pos, galley, theme::TEXT);
    resp.on_hover_text(full);
}

/// Centered empty-state hint with an accent line and optional subtitle.
fn empty_hint(
    ui: &mut egui::Ui,
    accent: egui::Color32,
    title: &str,
    subtitle: &str,
) {
    ui.add_space(48.0);
    ui.vertical_centered(|ui| {
        ui.label(egui::RichText::new(title).strong().size(16.0).color(accent));
        if !subtitle.is_empty() {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(subtitle)
                    .color(theme::TEXT_MUTED)
                    .size(12.5),
            );
        }
    });
}

impl RustyTraceApp {
    /// Fallback: synthesize WebFlows from raw NetworkFlows when payload parsing found nothing.
    /// Matches TCP flows on common web ports (80, 443, 8080, 8443, etc.) and classifies
    /// them as HTTP or HTTPS based on the remote port.
    fn synthesize_web_flows_from_network(flows: &[crate::core::NetworkFlow]) -> Vec<crate::core::WebFlow> {
        use crate::core::WebFlow;
        use crate::types::WebProtocolType;
        use chrono::Utc;

        let mut web_flows: Vec<WebFlow> = Vec::new();
        let mut id_counter: u64 = 0;

        for flow in flows {
            if flow.protocol != crate::types::ProtocolType::Tcp {
                continue;
            }

            let web_proto = match flow.remote_port {
                80 | 8080 | 8000 | 8888 | 3000 | 5000 | 9090 | 8008 | 8880 => WebProtocolType::Http,
                443 | 8443 | 4443 | 5443 | 9443 => WebProtocolType::Https,
                _ => continue,
            };

            let is_encrypted = web_proto != WebProtocolType::Http;
            let tls_version = if is_encrypted { "TLS/QUIC".to_string() } else { String::new() };
            let encryption_type = if is_encrypted { "TLS".to_string() } else { "NONE".to_string() };
            let entropy = flow.entropy;

            web_flows.push(WebFlow {
                flow_id: id_counter,
                process_pid: flow.process_pid,
                process_name: flow.process_name.clone(),
                process_path: flow.process_path.clone(),
                local_ip: flow.local_ip.clone(),
                local_port: flow.local_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                direction: flow.direction.clone(),
                protocol: web_proto,
                tls_version,
                is_encrypted,
                http_method: String::new(),
                url: String::new(),
                host: flow.remote_ip.clone(),
                bytes_sent: flow.metrics.bytes_sent,
                bytes_received: flow.metrics.bytes_received,
                packet_count: flow.metrics.packet_count,
                start_time: flow.metrics.start_time,
                end_time: flow.metrics.end_time,
                tls_handshake: None,
                http_request: None,
                entropy,
                encryption_type,
            });
            id_counter += 1;
        }

        web_flows
    }
}

impl eframe::App for RustyTraceApp {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.update_ui(ctx, frame);
    }
}
