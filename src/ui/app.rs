/// Main Application State for egui

use eframe::egui;
use crate::core::{RuleEngine, FlowProcessor, ProcessInfo};
use crate::wfp::WFPBackend;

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
        if let Some(visuals) = &cc.egui_ctx.style() {
            cc.egui_ctx.set_visuals(egui::Visuals::light());
        }

        tracing::info!("RustyTraceApp created");

        let mut wfp = WFPBackend::new().unwrap_or_default();
        let _ = wfp.initialize();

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
        }
    }

    /// Update WFP status
    fn update_wfp_status(&mut self) {
        if self.wfp_backend.is_initialized() {
            if self.wfp_backend.has_admin_rights() {
                self.wfp_status = WFPStatus::Ready;
            } else {
                self.wfp_status = WFPStatus::NoAdminRights;
            }
        }
    }

    /// Refresh process list
    fn refresh_processes(&mut self) {
        self.processes = crate::core::enumerate_processes();
    }

    /// Main update loop
    fn update_ui(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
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
                    }
                });
                ui.label(format!("WFP: {}", self.wfp_status));
            });
        });

        // Main content
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("RustyTrace Network Monitor");
            ui.separator();

            if self.show_flow_table {
                ui.heading("Network Flows");
                ui.label(format!("Active flows: {}", self.flows.len()));
                ui.separator();
            }

            if self.show_process_table {
                ui.heading("Processes");
                ui.label(format!("Running processes: {}", self.processes.len()));
                ui.separator();
            }

            if self.show_web_traffic {
                ui.heading("Web Traffic");
            }
        });

        // Settings panel
        if self.show_settings {
            egui::Window::new("Settings")
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.heading("Settings");
                    ui.add(egui::Slider::new(&mut self.refresh_interval, 0.1..=5.0).text("Refresh (s)"));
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
