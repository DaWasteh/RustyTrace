/// Rule Table - Display and manage access rules
/// Phase 6: Bidirectional sync with FlowTable and WebTraffic
use crate::core::AccessRule;
use crate::types::RuleAction;
use eframe::egui;

/// State for the rule table widget
#[derive(Default)]
pub struct RuleTableWidget {
    /// All rules
    rules: Vec<AccessRule>,
    /// Currently selected rule ID
    selected_rule_id: Option<u32>,
    /// Filter text for searching rules
    filter_text: String,
    /// Sort by column (rule_id, process_path, action, direction)
    sort_column: RuleSortColumn,
    /// Sort direction (ascending/descending)
    sort_ascending: bool,
    /// Callbacks for bidirectional sync (Phase 6)
    on_pid_filter_changed: Option<Box<dyn FnMut(Option<u32>)>>,
    on_flow_selected: Option<Box<dyn FnMut(Option<u64>)>>,
    /// Callback for rule changes (toggle/delete) — syncs back to engine (Phase 6)
    on_rule_changed: Option<Box<dyn FnMut(&AccessRule)>>,
    /// Callback for rule deletion
    on_rule_deleted: Option<Box<dyn FnMut(u32)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleSortColumn {
    RuleId,
    ProcessPath,
    Action,
    Direction,
}

impl Default for RuleSortColumn {
    fn default() -> Self {
        RuleSortColumn::RuleId
    }
}

impl RuleTableWidget {
    /// Create a new rule table widget
    pub fn new() -> Self {
        Self::default()
    }

    /// Set callback for PID filter changes (Phase 6: bidirectional sync)
    pub fn set_pid_filter_callback(&mut self, callback: impl FnMut(Option<u32>) + 'static) {
        self.on_pid_filter_changed = Some(Box::new(callback));
    }

    /// Set callback for flow selection (Phase 6: bidirectional sync)
    pub fn set_flow_selection_callback(&mut self, callback: impl FnMut(Option<u64>) + 'static) {
        self.on_flow_selected = Some(Box::new(callback));
    }

    /// Set callback for rule changes (Phase 6: sync back to engine)
    pub fn set_rule_changed_callback(&mut self, callback: impl FnMut(&AccessRule) + 'static) {
        self.on_rule_changed = Some(Box::new(callback));
    }

    /// Set callback for rule deletion (Phase 6: sync back to engine)
    pub fn set_rule_deleted_callback(&mut self, callback: impl FnMut(u32) + 'static) {
        self.on_rule_deleted = Some(Box::new(callback));
    }

    /// Update rules
    pub fn update_rules(&mut self, rules: Vec<AccessRule>) {
        self.rules = rules;
    }

    /// Get all rules
    pub fn rules(&self) -> &[AccessRule] {
        &self.rules
    }

    /// Get selected rule ID
    pub fn selected_rule_id(&self) -> Option<u32> {
        self.selected_rule_id
    }

    /// Set selected rule ID
    pub fn set_selected_rule_id(&mut self, id: Option<u32>) {
        self.selected_rule_id = id;
    }

    /// Get rule count
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Get enabled rule count
    pub fn enabled_count(&self) -> usize {
        self.rules.iter().filter(|r| r.enabled).count()
    }

    /// Get blocked rule count
    pub fn blocked_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.enabled && r.action == RuleAction::Block)
            .count()
    }

    /// Get allowed rule count
    pub fn allowed_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.enabled && r.action == RuleAction::Allow)
            .count()
    }

    /// Toggle rule enabled state
    pub fn toggle_rule_enabled(&mut self, rule_id: u32) {
        if let Some(rule) = self.rules.iter_mut().find(|r| r.rule_id == rule_id) {
            rule.enabled = !rule.enabled;
            // Phase 6: Notify engine of change
            if let Some(ref mut callback) = self.on_rule_changed {
                callback(rule);
            }
        }
    }

    /// Remove a rule by ID
    pub fn remove_rule(&mut self, rule_id: u32) -> bool {
        let len_before = self.rules.len();
        self.rules.retain(|r| r.rule_id != rule_id);
        if self.rules.len() < len_before {
            if self.selected_rule_id == Some(rule_id) {
                self.selected_rule_id = None;
            }
            // Phase 6: Notify engine of deletion
            if let Some(ref mut callback) = self.on_rule_deleted {
                callback(rule_id);
            }
            true
        } else {
            false
        }
    }

    /// Draw the rule table widget
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        // Statistics bar
        self.draw_stats_bar(ui);
        ui.separator();

        // Filter + controls
        self.draw_controls(ui);
        ui.separator();

        // Table
        self.draw_table(ui);
    }

    fn draw_stats_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("📋 Rules: ");
            ui.colored_label(egui::Color32::WHITE, format!("{}", self.rule_count()));

            if self.rule_count() > 0 {
                ui.separator();
                ui.label("✅ Allow: ");
                ui.colored_label(
                    egui::Color32::from_rgb(100, 255, 100),
                    format!("{}", self.allowed_count()),
                );

                ui.separator();
                ui.label("🚫 Block: ");
                ui.colored_label(
                    egui::Color32::from_rgb(255, 100, 100),
                    format!("{}", self.blocked_count()),
                );

                ui.separator();
                ui.label("⏸️ Disabled: ");
                ui.colored_label(
                    egui::Color32::from_rgb(150, 150, 150),
                    format!("{}", self.rule_count() - self.enabled_count()),
                );
            }
        });
    }

    fn draw_controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            // Filter input
            ui.label("🔍 Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter_text)
                    .hint_text("Search by process path..."),
            );

            ui.separator();

            // Sort buttons
            ui.label("Sort:");
            if ui
                .button(if self.sort_column == RuleSortColumn::RuleId {
                    "↑ ID"
                } else {
                    "ID"
                })
                .clicked()
            {
                self.toggle_sort(RuleSortColumn::RuleId);
            }
            if ui
                .button(if self.sort_column == RuleSortColumn::ProcessPath {
                    "↑ Path"
                } else {
                    "Path"
                })
                .clicked()
            {
                self.toggle_sort(RuleSortColumn::ProcessPath);
            }
            if ui
                .button(if self.sort_column == RuleSortColumn::Action {
                    "↑ Action"
                } else {
                    "Action"
                })
                .clicked()
            {
                self.toggle_sort(RuleSortColumn::Action);
            }
            if ui
                .button(if self.sort_column == RuleSortColumn::Direction {
                    "↑ Direction"
                } else {
                    "Direction"
                })
                .clicked()
            {
                self.toggle_sort(RuleSortColumn::Direction);
            }

            ui.separator();

            // Toggle all enabled
            if ui.button("Enable All").clicked() {
                for rule in &mut self.rules {
                    rule.enabled = true;
                }
            }
            if ui.button("Disable All").clicked() {
                for rule in &mut self.rules {
                    rule.enabled = false;
                }
            }

            ui.separator();

            // Delete selected
            if ui
                .add_enabled(
                    self.selected_rule_id.is_some(),
                    egui::Button::new("🗑️ Delete Selected"),
                )
                .clicked()
            {
                if let Some(id) = self.selected_rule_id {
                    self.remove_rule(id);
                }
            }
        });
    }

    fn toggle_sort(&mut self, column: RuleSortColumn) {
        if self.sort_column == column {
            self.sort_ascending = !self.sort_ascending;
        } else {
            self.sort_column = column;
            self.sort_ascending = true;
        }
        self.sort_rules();
    }

    fn sort_rules(&mut self) {
        self.rules.sort_by(|a, b| {
            let cmp = match self.sort_column {
                RuleSortColumn::RuleId => a.rule_id.cmp(&b.rule_id),
                RuleSortColumn::ProcessPath => a.process_path.cmp(&b.process_path),
                RuleSortColumn::Action => Ord::cmp(&a.action, &b.action),
                RuleSortColumn::Direction => Ord::cmp(&a.direction, &b.direction),
            };
            if self.sort_ascending {
                cmp
            } else {
                cmp.reverse()
            }
        });
    }

    fn draw_table(&mut self, ui: &mut egui::Ui) {
        let num_rows = self.filtered_rule_count();

        // Use a scroll area for the table
        egui::ScrollArea::vertical()
            .max_height(450.0)
            .show(ui, |ui| {
                // Header row
                ui.horizontal(|ui| {
                    self.draw_header_row(ui);
                });
                ui.separator();

                // Data rows
                let filtered_rules = self.get_filtered_rules();
                // Collect click/toggle results to defer mutation
                let mut click_result: Option<(u32, bool, String)> = None;
                let mut toggle_result: Option<u32> = None;
                let mut delete_result: Option<u32> = None;

                for rule_ref in &filtered_rules {
                    let rule_id = rule_ref.rule_id;
                    let rule_enabled = rule_ref.enabled;
                    let rule_action = rule_ref.action;
                    let rule_process_path = rule_ref.process_path.clone();
                    let rule_temporary = rule_ref.temporary;
                    let rule_ttl_seconds = rule_ref.ttl_seconds;
                    let rule_direction = rule_ref.direction;
                    let is_selected = self.selected_rule_id == Some(rule_id);

                    let response = ui
                        .horizontal(|ui| {
                            // Rule ID
                            ui.label(format!("{}", rule_id));

                            // Status indicator
                            if rule_enabled {
                                let status_color = if rule_action == RuleAction::Block {
                                    egui::Color32::from_rgb(255, 80, 80)
                                } else {
                                    egui::Color32::from_rgb(80, 255, 80)
                                };
                                ui.colored_label(status_color, "●");
                            } else {
                                ui.colored_label(egui::Color32::from_rgb(150, 150, 150), "○");
                            }

                            // Process Path
                            let display_path = if rule_process_path.len() > 40 {
                                format!("{}...", &rule_process_path[..37])
                            } else {
                                rule_process_path.clone()
                            };
                            ui.label(display_path);

                            // Action
                            let action_text = if rule_enabled {
                                rule_action.to_string()
                            } else {
                                "DISABLED".to_string()
                            };
                            let action_color = if rule_action == RuleAction::Block {
                                egui::Color32::from_rgb(255, 120, 120)
                            } else {
                                egui::Color32::from_rgb(120, 255, 120)
                            };
                            ui.colored_label(action_color, action_text);

                            // Direction
                            ui.label(rule_direction.to_string());

                            // TTL (if temporary)
                            if rule_temporary {
                                ui.colored_label(
                                    egui::Color32::from_rgb(255, 200, 50),
                                    format!("{}s", rule_ttl_seconds),
                                );
                            } else {
                                ui.colored_label(egui::Color32::from_rgb(150, 150, 150), "∞");
                            }

                            // Actions column
                            ui.horizontal(|ui| {
                                // Toggle enabled
                                let btn_text = if rule_enabled { "⏸️" } else { "▶️" };
                                if ui.button(btn_text).clicked() {
                                    toggle_result = Some(rule_id);
                                }

                                // Delete
                                if ui.button("🗑️").clicked() {
                                    delete_result = Some(rule_id);
                                }
                            });
                        })
                        .response;

                    if response.clicked() {
                        let was_selected = self.selected_rule_id == Some(rule_id);
                        click_result = Some((rule_id, was_selected, rule_process_path));
                    }

                    // Apply row background color
                    if is_selected {
                        let rect = ui.max_rect();
                        ui.painter()
                            .rect_filled(rect, 2.0, egui::Color32::from_rgb(80, 120, 180));
                    }

                    ui.add_space(2.0);
                }

                // Apply collected results inside the scroll area closure
                if let Some(rule_id) = toggle_result {
                    self.toggle_rule_enabled(rule_id);
                }
                if let Some(rule_id) = delete_result {
                    self.remove_rule(rule_id);
                }
                if let Some((rule_id, was_selected, ref process_path)) = click_result {
                    self.selected_rule_id = if was_selected { None } else { Some(rule_id) };
                    if let Some(ref mut callback) = self.on_flow_selected {
                        callback(None);
                    }

                    // Phase 6: Bidirectional sync — set PID filter for matching process
                    if !was_selected {
                        if let Some(ref mut callback) = self.on_pid_filter_changed {
                            let pid = crate::core::enumerate_processes()
                                .into_iter()
                                .find(|p| {
                                    p.name.to_lowercase().contains(&process_path.to_lowercase())
                                        || p.path
                                            .to_lowercase()
                                            .contains(&process_path.to_lowercase())
                                })
                                .map(|p| p.pid);
                            callback(pid);
                        }
                    } else {
                        if let Some(ref mut callback) = self.on_pid_filter_changed {
                            callback(None);
                        }
                    }
                }
            });

        if num_rows == 0 {
            ui.centered_and_justified(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(150, 150, 150),
                    if self.rule_count() == 0 {
                        "No rules defined. Click 'Add Rule' to create one."
                    } else {
                        "No rules match the current filter."
                    },
                );
            });
        }
    }

    fn draw_header_row(&self, ui: &mut egui::Ui) {
        ui.strong("ID");
        ui.strong("Status");
        ui.strong("Process Path");
        ui.strong("Action");
        ui.strong("Direction");
        ui.strong("TTL");
        ui.strong("Actions");
    }

    fn get_filtered_rules(&self) -> Vec<&AccessRule> {
        let filter = self.filter_text.to_lowercase();
        if filter.is_empty() {
            self.rules.iter().collect()
        } else {
            self.rules
                .iter()
                .filter(|r| r.process_path.to_lowercase().contains(&filter))
                .collect()
        }
    }

    fn filtered_rule_count(&self) -> usize {
        self.get_filtered_rules().len()
    }
}
