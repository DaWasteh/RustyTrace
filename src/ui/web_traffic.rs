/// Web Traffic Panel for displaying web traffic analysis
use eframe::egui;

/// Web traffic panel
pub struct WebTrafficPanel {
    flows: Vec<crate::core::WebFlow>,
    statistics: serde_json::Value,
}

impl WebTrafficPanel {
    pub fn new() -> Self {
        Self {
            flows: Vec::new(),
            statistics: serde_json::json!({
                "total_flows": 0,
                "encrypted_flows": 0,
                "unencrypted_flows": 0,
            }),
        }
    }

    pub fn update_flows(
        &mut self,
        flows: Vec<crate::core::WebFlow>,
        parser: &crate::core::WebTrafficParser,
    ) {
        self.flows = flows;
        self.statistics = parser.get_statistics();
    }

    /// Draw the web traffic panel
    pub fn draw(&self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            // Statistics
            ui.heading("Web Traffic Statistics");
            ui.horizontal(|ui| {
                ui.label(format!("Total: {}", self.statistics["total_flows"]));
                ui.label(format!("Encrypted: {}", self.statistics["encrypted_flows"]));
                ui.label(format!(
                    "Unencrypted: {}",
                    self.statistics["unencrypted_flows"]
                ));
            });
            ui.separator();

            // Flow list
            for flow in &self.flows {
                ui.horizontal(|ui| {
                    ui.label(&flow.host);
                    ui.label(&flow.url);
                    ui.label(&flow.protocol.to_string());
                    if flow.is_encrypted {
                        ui.colored_label(egui::Color32::GREEN, "Encrypted");
                    } else {
                        ui.colored_label(egui::Color32::RED, "Not Encrypted");
                    }
                });
            }
        });
    }
}

impl Default for WebTrafficPanel {
    fn default() -> Self {
        Self::new()
    }
}
