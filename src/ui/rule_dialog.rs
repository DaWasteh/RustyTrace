/// Rule Dialog - Modal for creating/editing access rules
use crate::types::{RuleAction, RuleDirection};
use eframe::egui;

#[cfg(windows)]
fn pick_executable_file() -> Option<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let mut file_buffer = [0u16; 1024];
    let filter: Vec<u16> = "Executables (*.exe)\0*.exe\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Select process executable\0".encode_utf16().collect();

    let mut ofn = OPENFILENAMEW::default();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = PCWSTR(filter.as_ptr());
    ofn.lpstrFile = PWSTR(file_buffer.as_mut_ptr());
    ofn.nMaxFile = file_buffer.len() as u32;
    ofn.lpstrTitle = PCWSTR(title.as_ptr());
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    let picked = unsafe { GetOpenFileNameW(&mut ofn).as_bool() };
    if !picked {
        return None;
    }

    let len = file_buffer
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buffer.len());
    (len > 0).then(|| String::from_utf16_lossy(&file_buffer[..len]))
}

#[cfg(not(windows))]
fn pick_executable_file() -> Option<String> {
    None
}

/// State for the rule creation/editing dialog
#[derive(Debug, Clone)]
pub struct RuleDialogState {
    /// Whether the dialog is open
    pub open: bool,
    /// Process path input
    pub process_path: String,
    /// Selected action
    pub action: RuleAction,
    /// Selected direction
    pub direction: RuleDirection,
    /// Whether the rule is temporary
    pub temporary: bool,
    /// TTL in seconds
    pub ttl_seconds: u64,
    /// Whether to browse for a file
    pub show_browse: bool,
    /// Pending rule to save (set when user clicks Save, cleared after processing)
    pub pending_save: Option<(String, RuleAction, RuleDirection, bool, u64)>,
}

impl Default for RuleDialogState {
    fn default() -> Self {
        Self {
            open: false,
            process_path: String::new(),
            action: RuleAction::Block,
            direction: RuleDirection::Both,
            temporary: false,
            ttl_seconds: 600,
            show_browse: false,
            pending_save: None,
        }
    }
}

impl RuleDialogState {
    /// Create a new dialog state, opened
    pub fn new() -> Self {
        Self::default()
    }

    /// Open the dialog with default values
    pub fn open_dialog(&mut self) {
        self.process_path.clear();
        self.action = RuleAction::Block;
        self.direction = RuleDirection::Both;
        self.temporary = false;
        self.ttl_seconds = 600;
        self.show_browse = false;
        self.open = true;
        self.pending_save = None;
    }

    /// Check if the form is valid
    pub fn is_valid(&self) -> bool {
        !self.process_path.trim().is_empty()
    }

    /// Reset to default state
    pub fn reset(&mut self) {
        self.process_path.clear();
        self.action = RuleAction::Block;
        self.direction = RuleDirection::Both;
        self.temporary = false;
        self.ttl_seconds = 600;
        self.show_browse = false;
        self.pending_save = None;
    }

    /// Check if there's a pending save (set when user clicks Save)
    pub fn has_pending_save(&self) -> bool {
        self.pending_save.is_some()
    }

    /// Get and clear the pending save
    pub fn take_pending_save(&mut self) -> Option<(String, RuleAction, RuleDirection, bool, u64)> {
        self.pending_save.take()
    }
}

/// Draw the rule dialog modal
pub fn draw_rule_dialog(
    ctx: &egui::Context,
    state: &mut RuleDialogState,
    _on_save: impl FnOnce(&str, RuleAction, RuleDirection, bool, u64),
) {
    if !state.open {
        return;
    }

    egui::Window::new("Add Access Rule")
        .collapsible(false)
        .resizable(false)
        .pivot(egui::Align2::CENTER_CENTER)
        .default_width(420.0)
        .show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.heading("📋 New Access Rule");
            });
            ui.separator();

            // Process Path
            ui.label("Process Path:");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut state.process_path)
                    .hint_text("e.g., notepad.exe or C:\\Windows\\System32\\notepad.exe"));
                if ui.button("📁 Browse").clicked() {
                    if let Some(path) = pick_executable_file() {
                        state.process_path = path;
                        state.show_browse = false;
                    } else {
                        state.show_browse = true;
                    }
                }
            });

            if state.show_browse {
                ui.collapsing("Select Executable", |ui| {
                    ui.label("Der native Dateidialog wurde geschlossen. Du kannst den Pfad manuell eingeben oder einen Prozessnamen wie chrome.exe verwenden.");
                    if ui.button("Close hint").clicked() {
                        state.show_browse = false;
                    }
                });
            }

            ui.separator();

            // Action selection
            ui.label("Action:");
            ui.horizontal(|ui| {
                let block_selected = ui.selectable_value(
                    &mut state.action,
                    RuleAction::Block,
                    "🚫 Block",
                ).clicked();
                let allow_selected = ui.selectable_value(
                    &mut state.action,
                    RuleAction::Allow,
                    "✅ Allow",
                ).clicked();

                if block_selected || allow_selected {
                    // Force repaint to update color
                    ui.ctx().request_repaint();
                }
            });

            // Direction selection
            ui.label("Direction:");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut state.direction, RuleDirection::Outbound, "⬆️ Outbound");
                ui.selectable_value(&mut state.direction, RuleDirection::Inbound, "⬇️ Inbound");
                ui.selectable_value(&mut state.direction, RuleDirection::Both, "🔄 Both");
            });

            ui.separator();

            // Temporary rule toggle
            ui.horizontal(|ui| {
                ui.checkbox(&mut state.temporary, "Temporary rule");
                if state.temporary {
                    ui.add(egui::Slider::new(&mut state.ttl_seconds, 60..=86400)
                        .text("TTL (seconds)"));
                }
            });

            ui.separator();

            // Summary preview
            ui.scope(|ui| {
                ui.style_mut().override_text_style = Some(egui::TextStyle::Body);
                ui.colored_label(
                    egui::Color32::from_rgb(150, 150, 150),
                    format!(
                        "Preview: {} {} {} traffic for '{}'",
                        if state.action == RuleAction::Block { "Block" } else { "Allow" },
                        match state.direction {
                            RuleDirection::Both => "all",
                            RuleDirection::Outbound => "outbound",
                            RuleDirection::Inbound => "inbound",
                        },
                        if state.temporary { format!("(TTL: {}s)", state.ttl_seconds) } else { "permanent".to_string() },
                        state.process_path.chars().take(30).collect::<String>(),
                    ),
                );
            });

            ui.separator();

            // Buttons
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| {
                    if ui.button("❌ Cancel").clicked() {
                        state.open = false;
                        state.reset();
                    }
                });

                ui.with_layout(egui::Layout::left_to_right(egui::Align::Max), |ui| {
                    let can_save = state.is_valid();
                    if ui.add_enabled(can_save, egui::Button::new("✅ Save Rule")).clicked() {
                        // Phase 6: Store pending save instead of calling callback
                        // The app will process it after the dialog is drawn
                        state.pending_save = Some((
                            state.process_path.clone(),
                            state.action,
                            state.direction,
                            state.temporary,
                            state.ttl_seconds,
                        ));
                        // Keep dialog open briefly so user sees the save confirmation
                        // Actually, let's close it immediately and let the app process
                        state.open = false;
                        state.reset();
                    }
                });
            });
        });
}

/// Draw the rule detail/preview in a compact form
pub fn draw_rule_preview(ui: &mut egui::Ui, rule: &crate::core::AccessRule) {
    let action_color = if rule.action == RuleAction::Block {
        egui::Color32::from_rgb(255, 100, 100)
    } else {
        egui::Color32::from_rgb(100, 255, 100)
    };

    ui.horizontal(|ui| {
        // Status indicator
        if rule.enabled {
            ui.colored_label(action_color, format!("● {}", rule.action));
        } else {
            ui.colored_label(egui::Color32::from_rgb(150, 150, 150), "◌ DISABLED");
        }

        ui.label("│");
        ui.label(format!("{} ", rule.direction));

        if !rule.enabled {
            ui.colored_label(egui::Color32::from_rgb(150, 150, 150), "[DISABLED] ");
        }

        // Truncate long paths
        let display_path = if rule.process_path.len() > 40 {
            format!("{}...", &rule.process_path[..37])
        } else {
            rule.process_path.clone()
        };
        ui.label(display_path);

        if rule.temporary {
            ui.colored_label(
                egui::Color32::from_rgb(255, 200, 50),
                format!("(TTL: {}s)", rule.ttl_seconds),
            );
        }
    });
}
