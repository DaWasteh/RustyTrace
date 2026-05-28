/// Flow Table Widget for displaying network flows

use eframe::egui;

/// Flow table widget
pub struct FlowTableWidget {
    flows: Vec<crate::core::NetworkFlow>,
    selected_flow: Option<u64>,
}

impl FlowTableWidget {
    pub fn new() -> Self {
        Self {
            flows: Vec::new(),
            selected_flow: None,
        }
    }

    pub fn update_flows(&mut self, flows: Vec<crate::core::NetworkFlow>) {
        self.flows = flows;
    }

    /// Draw the flow table
    pub fn draw(&self, ctx: &egui::Context) {
        egui::ScrollArea::vertical().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("Total flows: {}", self.flows.len()));
            });
            ui.separator();

            // Table header
            ui.horizontal(|ui| {
                ui.label("Flow ID");
                ui.label("Process");
                ui.label("Local");
                ui.label("Remote");
                ui.label("Bytes");
                ui.label("Protocol");
                ui.label("Encryption");
            });
            ui.separator();

            // Flow rows
            for flow in &self.flows {
                ui.horizontal(|ui| {
                    ui.label(format!("{}", flow.flow_id));
                    ui.label(&flow.process_name);
                    ui.label(format!("{}:{}", flow.local_ip, flow.local_port));
                    ui.label(format!("{}:{}", flow.remote_ip, flow.remote_port));
                    ui.label(format!("{}", flow.metrics.total_bytes()));
                    ui.label(flow.protocol.to_string());
                    ui.label(flow.encryption_type.to_string());
                });
            }
        });
    }
}

impl Default for FlowTableWidget {
    fn default() -> Self {
        Self::new()
    }
}
