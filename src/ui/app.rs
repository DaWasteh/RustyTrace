use crate::core::{FlowProcessor, ProcessInfo, RuleEngine};
use crate::wfp::WFPBackend;
/// Main Application State for egui
use eframe::egui;

/// Main application state
pub struct RustyTraceApp {
    // UI state
    show_flow_table: bool,
    show_process_table: bool,
    show_web_traffic: bool,
    show_settings: bool,

    // Data
    flows: Vec<crate::core::NetworkFlow>,
    processes: Vec<ProcessInfo>,
    wfp_status: WFPStatus,

    // Components
    rule_engine: RuleEngine,
    flow_processor: FlowProcessor,
    wfp_backend: WFPBackend,

    // UI controls
    refresh_interval: f32,
    selected_process: Option<u32>,

    // Internal: track last refresh time for periodic updates
    last_refresh_time: std::time::Instant,
    // Track flow counter to detect new flows
    last_flow_count: u64,
}

#[derive(Debug, Clone)]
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
            WFPStatus::Ready => write!(f, "Ready"),
            WFPStatus::Error(e) => write!(f, "Error: {}", e),
            WFPStatus::NoAdminRights => write!(f, "No Admin Rights (Stub Mode)"),
        }
    }
}

impl RustyTraceApp {
    /// Create a new application instance
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::light());

        tracing::info!("RustyTraceApp created");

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

        Self {
            show_flow_table: true,
            show_process_table: true,
            show_web_traffic: true,
            show_settings: false,
            flows: Vec::new(),
            processes: Vec::new(),
            wfp_status: WFPStatus::Initializing,
            rule_engine: RuleEngine::new(),
            flow_processor: FlowProcessor::new(),
            wfp_backend: wfp,
            refresh_interval: 1.0,
            selected_process: None,
            last_refresh_time: std::time::Instant::now(),
            last_flow_count: 0,
        }
    }

    /// Update WFP status
    fn update_wfp_status(&mut self) {
        let initialized = self.wfp_backend.is_initialized();
        let has_admin = self.wfp_backend.has_admin_rights();
        tracing::debug!(
            "[UI] WFP status check: initialized={}, has_admin={}, current={:?}",
            initialized, has_admin, self.wfp_status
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
        tracing::info!(
            "[UI] Refreshed processes: {} processes found",
            procs.len()
        );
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
            tracing::info!("[UI] Processed {} new flows (total: {})", processed, current_count);
        }

        // Update the display flows from the processor
        self.flows = self.flow_processor.get_flows().iter().cloned().collect();
    }

    /// Main update loop
    fn update_ui(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Update WFP status every frame (cheap check)
        self.update_wfp_status();

        // Periodic refresh based on refresh_interval
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refresh_time).as_secs_f32();
        if elapsed >= self.refresh_interval {
            self.refresh_processes();
            self.refresh_flows();
            self.last_refresh_time = now;
            // Request repaint so the UI updates after data refresh
            ctx.request_repaint();
        }

        // Menu bar
        egui::TopBottomPanel::top("menu_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Exit").clicked() {
                        std::process::exit(0);
                    }
                });
                ui.menu_button("View", |ui| {
                    ui.checkbox(&mut self.show_flow_table, "Flows");
                    ui.checkbox(&mut self.show_process_table, "Processes");
                    ui.checkbox(&mut self.show_web_traffic, "Web Traffic");
                    ui.separator();
                    if ui.button("Settings").clicked() {
                        self.show_settings = !self.show_settings;
                    }
                });
                ui.menu_button("Rules", |ui| {
                    if ui.button("Add Rule").clicked() {
                        // TODO: Show rule dialog
                    }
                    if ui.button("Clear All").clicked() {
                        self.rule_engine.clear_rules();
                        self.flow_processor.clear();
                        self.wfp_backend.clear_flows();
                        self.last_flow_count = 0;
                        self.flows.clear();
                    }
                });
                ui.label(format!("WFP: {}", self.wfp_status));
            });
        });

        // Main content
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("RustyTrace Network Monitor");
            ui.separator();

            // WFP status indicator with color
            let status_color = match &self.wfp_status {
                WFPStatus::Initializing => egui::Color32::YELLOW,
                WFPStatus::Ready => egui::Color32::GREEN,
                WFPStatus::Error(_) => egui::Color32::RED,
                WFPStatus::NoAdminRights => egui::Color32::LIGHT_BLUE,
            };
            ui.label("WFP Status: ");
            let status_text = self.wfp_status.to_string();
            ui.colored_label(status_color, status_text);

            // Debug info - shows raw backend state
            ui.horizontal(|ui| {
                ui.label("[DEBUG] ");
                ui.label(format!(
                    "initialized={} admin={} wfp_avail={} flows_captured={} flows_processed={}",
                    self.wfp_backend.is_initialized(),
                    self.wfp_backend.has_admin_rights(),
                    self.wfp_backend.is_wfp_available(),
                    self.wfp_backend.flow_count(),
                    self.flow_processor.flow_count(),
                ));
            });
            ui.separator();

            if self.show_flow_table {
                ui.heading("Network Flows");
                ui.label(format!("Active flows: {}", self.flows.len()));
                if self.flows.is_empty() {
                    if self.wfp_status == WFPStatus::NoAdminRights {
                        ui.colored_label(egui::Color32::YELLOW, "No admin rights — running in monitoring stub mode. Flows will appear with administrator privileges.");
                    } else if self.wfp_status == WFPStatus::Ready {
                        ui.colored_label(egui::Color32::GREEN, "WFP is active and capturing flows. Network traffic will appear here in real-time.");
                    } else {
                        ui.label("Waiting for flows...");
                    }
                } else {
                    // Flow table
                    egui::ScrollArea::vertical()
                        .max_height(400.0)
                        .show(ui, |ui| {
                            // Column headers
                            ui.horizontal(|ui| {
                                ui.label(format!("{:<6}", "ID"));
                                ui.label(format!("{:<12}", "PID"));
                                ui.label(format!("{:<20}", "Process"));
                                ui.label(format!("{:<8}", "Proto"));
                                ui.label(format!("{:<10}", "Dir"));
                                ui.label(format!("{:<20}", "Remote"));
                                ui.label(format!("{:<12}", "Bytes"));
                            });
                            ui.separator();

                            // Show most recent flows first (limit to 100)
                            let display_flows: Vec<_> = self.flows.iter().rev().take(100).collect();
                            for flow in display_flows {
                                ui.horizontal(|ui| {
                                    ui.label(format!("{:<6}", flow.flow_id));
                                    ui.label(format!("{:<12}", flow.process_pid));
                                    let truncated_name = if flow.process_name.len() > 18 {
                                        format!("{}..", &flow.process_name[..15])
                                    } else {
                                        flow.process_name.clone()
                                    };
                                    ui.label(format!("{:<20}", truncated_name));
                                    ui.colored_label(
                                        match flow.protocol {
                                            crate::types::ProtocolType::Tcp => egui::Color32::LIGHT_GREEN,
                                            crate::types::ProtocolType::Udp => egui::Color32::LIGHT_CYAN,
                                            _ => egui::Color32::LIGHT_YELLOW,
                                        },
                                        format!("{:<8}", flow.protocol),
                                    );
                                    ui.colored_label(
                                        if flow.direction == "OUTBOUND" {
                                            egui::Color32::LIGHT_GREEN
                                        } else {
                                            egui::Color32::LIGHT_CYAN
                                        },
                                        format!("{:<10}", flow.direction),
                                    );
                                    ui.label(format!("{:<20}", format!("{}:{}", flow.remote_ip, flow.remote_port)));
                                    let total = flow.metrics.bytes_sent + flow.metrics.bytes_received;
                                    let bytes_str = if total > 1_048_576 {
                                        format!("{:.1} MB", total as f64 / 1_048_576.0)
                                    } else if total > 1024 {
                                        format!("{:.1} KB", total as f64 / 1024.0)
                                    } else {
                                        format!("{} B", total)
                                    };
                                    ui.label(format!("{:<12}", bytes_str));
                                });
                            }
                        });
                }
                ui.separator();
            }

            if self.show_process_table {
                ui.heading("Processes");
                ui.label(format!("Running processes: {}", self.processes.len()));
                if !self.processes.is_empty() {
                    // Show a scrollable list of processes
                    egui::ScrollArea::vertical()
                        .max_height(400.0)
                        .show(ui, |ui| {
                            for proc in &self.processes {
                                ui.horizontal(|ui| {
                                    ui.label(format!("PID: {}", proc.pid));
                                    ui.label(format!("Name: {}", proc.name));
                                    if !proc.path.is_empty() {
                                        ui.label(format!("Path: {}", proc.path));
                                    }
                                    // Check if this process has network activity
                                    let has_activity = self.flows.iter().any(|f| f.process_pid == proc.pid);
                                    if has_activity {
                                        ui.colored_label(egui::Color32::GREEN, "●");
                                    } else {
                                        ui.colored_label(egui::Color32::DARK_GRAY, "○");
                                    }
                                });
                            }
                        });
                } else {
                    ui.label("No processes found.");
                }
                ui.separator();
            }

            if self.show_web_traffic {
                ui.heading("Web Traffic");
                ui.label("Web traffic capture not yet implemented.");
            }
        });

        // Settings panel
        if self.show_settings {
            egui::Window::new("Settings")
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.heading("Settings");
                    ui.add(
                        egui::Slider::new(&mut self.refresh_interval, 0.1..=5.0)
                            .text("Refresh (s)"),
                    );
                    if ui.button("Save").clicked() {
                        // TODO: Save settings
                    }
                });
        }
    }
}

impl eframe::App for RustyTraceApp {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.update_ui(ctx, frame);
    }
}
