/// Process Table Widget for displaying running processes
use eframe::egui;

/// Process table widget
pub struct ProcessTableWidget {
    processes: Vec<crate::core::ProcessInfo>,
    selected_process: Option<u32>,
}

impl ProcessTableWidget {
    pub fn new() -> Self {
        Self {
            processes: Vec::new(),
            selected_process: None,
        }
    }

    pub fn update_processes(&mut self, processes: Vec<crate::core::ProcessInfo>) {
        self.processes = processes;
    }

    /// Draw the process table
    pub fn draw(&self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("Total processes: {}", self.processes.len()));
            });
            ui.separator();

            // Table header
            ui.horizontal(|ui| {
                ui.label("PID");
                ui.label("Name");
                ui.label("Path");
            });
            ui.separator();

            // Process rows
            for process in &self.processes {
                ui.horizontal(|ui| {
                    ui.label(format!("{}", process.pid));
                    ui.label(&process.name);
                    ui.label(&process.path);
                });
            }
        });
    }
}

impl Default for ProcessTableWidget {
    fn default() -> Self {
        Self::new()
    }
}
