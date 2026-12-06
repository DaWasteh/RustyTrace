/// Flow Table Widget for displaying network flows
///
/// Features:
/// - Sortable columns (click header to sort ascending/descending)
/// - Row highlighting (selected row)
/// - Color coded by protocol + direction
/// - Duration formatting
/// - Byte-size formatting
use eframe::egui;

use crate::core::NetworkFlow;
use crate::ui::theme;

// ── Column definitions ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    FlowId,
    Pid,
    Process,
    Direction,
    Protocol,
    Source,
    Dest,
    Bytes,
    Duration,
}

impl Column {
    fn label(&self) -> &'static str {
        match self {
            Column::FlowId => "ID",
            Column::Pid => "PID",
            Column::Process => "Process",
            Column::Direction => "Direction",
            Column::Protocol => "Proto",
            Column::Source => "Source",
            Column::Dest => "Dest",
            Column::Bytes => "Bytes",
            Column::Duration => "Duration",
        }
    }
}

/// Owning sort key (avoids 'static lifetime issues)
#[derive(Debug, Clone)]
enum SortKey {
    U64(u64),
    F64(f64),
    Str(String),
}

impl PartialEq for SortKey {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (SortKey::U64(a), SortKey::U64(b)) => a == b,
            (SortKey::F64(a), SortKey::F64(b)) => {
                if a.is_nan() && b.is_nan() {
                    true
                } else {
                    a == b
                }
            }
            (SortKey::Str(a), SortKey::Str(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for SortKey {}

impl PartialOrd for SortKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SortKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (SortKey::U64(a), SortKey::U64(b)) => a.cmp(b),
            (SortKey::F64(a), SortKey::F64(b)) => match (a.is_nan(), b.is_nan()) {
                (true, true) => std::cmp::Ordering::Equal,
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal),
            },
            (SortKey::Str(a), SortKey::Str(b)) => a.cmp(b),
            _ => std::cmp::Ordering::Equal,
        }
    }
}

// ── Widget state ────────────────────────────────────────────────────────────

/// Flow table widget with sorting, selection, and color coding
pub struct FlowTableWidget {
    flows: Vec<NetworkFlow>,
    /// If Some, only show flows matching this PID
    pid_filter: Option<u32>,
    /// If Some, only show flows matching this rule's process pattern
    rule_filter: Option<u32>,
    selected_flow_id: Option<u64>,
    sort_state: Option<(Column, bool)>,
    max_rows: usize,
}

impl FlowTableWidget {
    pub fn new() -> Self {
        Self {
            flows: Vec::new(),
            pid_filter: None,
            rule_filter: None,
            selected_flow_id: None,
            sort_state: None,
            max_rows: 200,
        }
    }

    pub fn set_max_rows(&mut self, max_rows: usize) {
        self.max_rows = max_rows;
    }

    /// Set a PID filter — only show flows for this process
    pub fn set_pid_filter(&mut self, pid: Option<u32>) {
        self.pid_filter = pid;
    }

    /// Clear any PID filter
    pub fn clear_pid_filter(&mut self) {
        self.pid_filter = None;
    }

    /// Set a rule filter — only show flows matching this rule's process pattern
    pub fn set_rule_filter(&mut self, rule_id: Option<u32>) {
        self.rule_filter = rule_id;
    }

    /// Clear any rule filter
    pub fn clear_rule_filter(&mut self) {
        self.rule_filter = None;
    }

    /// Get the currently selected flow ID (for syncing with process table)
    pub fn selected_flow_id(&self) -> Option<u64> {
        self.selected_flow_id
    }

    /// Get the current PID filter (for syncing with other widgets)
    pub fn pid_filter(&self) -> Option<u32> {
        self.pid_filter
    }

    pub fn update_flows(&mut self, flows: Vec<NetworkFlow>) {
        let flows_changed = self.flows.len() != flows.len()
            || !self
                .flows
                .iter()
                .zip(&flows)
                .all(|(a, b)| a.flow_id == b.flow_id);

        self.flows = flows;

        if flows_changed {
            if let Some((col, asc)) = self.sort_state {
                self.sort_by_column(col, asc);
            }
        }
    }

    fn sort_by_column(&mut self, column: Column, ascending: bool) {
        self.sort_state = Some((column, ascending));
        self.flows.sort_by(|a, b| {
            let key_a = column.sort_key(a);
            let key_b = column.sort_key(b);
            if ascending {
                key_a.cmp(&key_b)
            } else {
                key_b.cmp(&key_a)
            }
        });
    }

    fn format_bytes(bytes: u64) -> String {
        if bytes > 1_048_576 {
            format!("{:.1} MB", bytes as f64 / 1_048_576.0)
        } else if bytes > 1024 {
            format!("{:.1} KB", bytes as f64 / 1024.0)
        } else {
            format!("{} B", bytes)
        }
    }

    fn format_duration(seconds: f64) -> String {
        if seconds < 1.0 {
            format!("{:.0} ms", seconds * 1000.0)
        } else if seconds < 60.0 {
            format!("{:.1} s", seconds)
        } else if seconds < 3600.0 {
            format!("{:.0}m {:.0}s", (seconds / 60.0).floor(), (seconds % 60.0).floor())
        } else {
            format!(
                "{:.0}h {:.0}m",
                (seconds / 3600.0).floor(),
                ((seconds % 3600.0) / 60.0).floor()
            )
        }
    }

    fn protocol_color(protocol: &str) -> egui::Color32 {
        match protocol {
            "TCP" => theme::GREEN,
            "UDP" => theme::ACCENT,
            "ICMP" => theme::YELLOW,
            _ => theme::TEXT_MUTED,
        }
    }

    /// Draw the table inside a given ui context (scrollable)
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        // Apply PID filter if set
        let pid_filter = self.pid_filter;
        let rule_filter = self.rule_filter;
        let flows = self.flows.clone();

        let filtered_flows: Vec<&NetworkFlow> = match pid_filter {
            Some(pid) => flows.iter().filter(|f| f.process_pid == pid).collect(),
            None => flows.iter().collect(),
        };

        // Apply rule filter if set — match flows by process_path pattern
        let display_flows: Vec<&NetworkFlow> = match rule_filter {
            Some(rule_id) => {
                // Get the rule's process path pattern from the rule engine
                if let Some(rule) = crate::core::get_rule_set()
                    .get_rules()
                    .into_iter()
                    .find(|r| r.rule_id == rule_id)
                {
                    let pattern = rule.process_path.to_lowercase();
                    filtered_flows
                        .into_iter()
                        .filter(|f| {
                            f.process_name.to_lowercase().contains(&pattern)
                                || f.process_path.to_lowercase().contains(&pattern)
                        })
                        .collect()
                } else {
                    // Rule no longer exists, clear filter
                    self.rule_filter = None;
                    filtered_flows
                }
            }
            None => filtered_flows,
        };

        // Show filter badges
        if let Some(pid) = self.pid_filter {
            ui.horizontal(|ui| {
                ui.label(format!("Filtered by PID {}", pid));
                if ui.small("✕ Clear").clicked() {
                    self.clear_pid_filter();
                    ui.ctx().request_repaint();
                }
            });
            ui.separator();
        }
        if let Some(rule_id) = self.rule_filter {
            ui.horizontal(|ui| {
                ui.label(format!("Filtered by Rule #{}", rule_id));
                if ui.small("✕ Clear").clicked() {
                    self.clear_rule_filter();
                    ui.ctx().request_repaint();
                }
            });
            ui.separator();
        }

        let all_columns = [
            Column::FlowId,
            Column::Pid,
            Column::Process,
            Column::Direction,
            Column::Protocol,
            Column::Source,
            Column::Dest,
            Column::Bytes,
            Column::Duration,
        ];

        // Column width ratios for proportional layout
        let ratios: [f32; 9] = [30.0, 55.0, 140.0, 70.0, 55.0, 140.0, 140.0, 65.0, 65.0];
        let total_ratio: f32 = ratios.iter().sum();
        let available_width = ui.available_width();
        let col_widths: [f32; 9] = ratios.map(|r| (r / total_ratio) * available_width);

        let header_height = 34.0;
        let row_height = 30.0;

        // ── Draw header ──────────────────────────────────────────────────
        let (header_rect, _header_response) = ui.allocate_exact_size(
            egui::vec2(available_width, header_height),
            egui::Sense::hover(),
        );

        let x_origin = header_rect.min.x;
        let mut cursor_x = x_origin;
        for (idx, &col) in all_columns.iter().enumerate() {
            let col_rect = egui::Rect::from_min_size(
                egui::pos2(cursor_x, header_rect.min.y),
                egui::vec2(col_widths[idx], header_height),
            );

            let is_sorted = self
                .sort_state
                .as_ref()
                .map(|(s, _)| *s == col)
                .unwrap_or(false);
            let bg = if is_sorted {
                theme::HEADER_BG_SORTED
            } else {
                theme::HEADER_BG
            };
            ui.painter().rect_filled(col_rect, egui::Rounding::same(3.0), bg);

            let mut label = col.label().to_string();
            if is_sorted {
                let (_, asc) = self.sort_state.unwrap();
                label.push_str(if asc { " ▲" } else { " ▼" });
            }

            ui.painter().text(
                col_rect.center(),
                egui::Align2::CENTER_CENTER,
                label,
                theme::mono(12.5),
                theme::TEXT,
            );

            // Click to sort
            let response = ui.interact(
                col_rect,
                egui::Id::new(("flow_header", idx)),
                egui::Sense::click(),
            );
            if response.clicked() {
                let current_asc = self.sort_state.as_ref().map(|(_, a)| *a).unwrap_or(true);
                let same_col = self
                    .sort_state
                    .as_ref()
                    .map(|(c, _)| *c == col)
                    .unwrap_or(false);
                let new_asc = if same_col { !current_asc } else { true };
                self.sort_by_column(col, new_asc);
                ui.ctx().request_repaint();
            }

            cursor_x += col_widths[idx];
        }

        // Header bottom rule
        ui.painter().line_segment(
            [
                egui::pos2(x_origin, header_rect.max.y),
                egui::pos2(x_origin + available_width, header_rect.max.y),
            ],
            (1.0, theme::GRID_LINE),
        );

        // ── Draw data rows ───────────────────────────────────────────────
        let scroll_area = egui::ScrollArea::vertical()
            .max_height(ui.available_height().max(row_height * 6.0))
            .auto_shrink([false, false]);

        scroll_area.show(ui, |ui| {
            for (row_idx, flow) in display_flows.iter().take(self.max_rows).enumerate() {
                let is_selected = self.selected_flow_id == Some(flow.flow_id);
                let zebra = row_idx % 2 == 1;

                let response = ui.allocate_response(
                    egui::vec2(available_width, row_height),
                    egui::Sense::click(),
                );
                let row_rect = response.rect;
                let hovered = response.hovered();

                let bg = theme::row_bg(is_selected, hovered, zebra);
                ui.painter().rect_filled(row_rect, 1.0, bg);

                // Left edge highlight for selected
                if is_selected {
                    ui.painter().line_segment(
                        [
                            egui::pos2(row_rect.min.x, row_rect.min.y),
                            egui::pos2(row_rect.min.x, row_rect.max.y),
                        ],
                        (3.0, theme::ACCENT),
                    );
                }

                let text_col = if is_selected {
                    egui::Color32::WHITE
                } else {
                    theme::TEXT
                };
                let proto_color = Self::protocol_color(&flow.protocol.to_string());

                // Column values
                let values: [String; 9] = [
                    format!("{}", flow.flow_id),
                    format!("{}", flow.process_pid),
                    if flow.process_name.chars().count() > 16 {
                        let truncated: String = flow.process_name.chars().take(14).collect();
                        format!("{truncated}…")
                    } else {
                        flow.process_name.clone()
                    },
                    flow.direction.clone(),
                    format!("{}", flow.protocol),
                    format!("{}:{}", flow.local_ip, flow.local_port),
                    format!("{}:{}", flow.remote_ip, flow.remote_port),
                    Self::format_bytes(flow.metrics.total_bytes()),
                    Self::format_duration(flow.metrics.duration_seconds()),
                ];

                let dir_color = if flow.direction.to_uppercase().contains("OUTBOUND") {
                    theme::GREEN
                } else {
                    theme::CYAN
                };

                let colors: [egui::Color32; 9] = [
                    theme::TEXT_DIM,
                    text_col,
                    text_col,
                    dir_color,
                    proto_color,
                    text_col,
                    text_col,
                    text_col,
                    text_col,
                ];

                let mut cx = row_rect.min.x;
                for (idx, (text, color)) in values.iter().zip(colors.iter()).enumerate() {
                    ui.painter().text(
                        egui::pos2(cx + 8.0, row_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        text.clone(),
                        theme::mono(12.0),
                        *color,
                    );
                    cx += col_widths[idx];
                }

                // Row click → select + filter by PID and matching rule
                if response.clicked() {
                    self.selected_flow_id = Some(flow.flow_id);
                    self.pid_filter = Some(flow.process_pid);

                    let matching_rules: Vec<u32> = crate::core::get_rule_set()
                        .get_rules()
                        .into_iter()
                        .filter(|r| {
                            r.enabled
                                && (flow
                                    .process_name
                                    .to_lowercase()
                                    .contains(&r.process_path.to_lowercase())
                                    || flow
                                        .process_path
                                        .to_lowercase()
                                        .contains(&r.process_path.to_lowercase()))
                        })
                        .map(|r| r.rule_id)
                        .collect();

                    if let Some(rule_id) = matching_rules.first() {
                        self.rule_filter = Some(*rule_id);
                    } else {
                        self.rule_filter = None;
                    }

                    ui.ctx().request_repaint();
                }
            }
        });
    }
}

impl Default for FlowTableWidget {
    fn default() -> Self {
        Self::new()
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

impl Column {
    fn sort_key(&self, flow: &NetworkFlow) -> SortKey {
        match self {
            Column::FlowId => SortKey::U64(flow.flow_id),
            Column::Pid => SortKey::U64(flow.process_pid as u64),
            Column::Process => SortKey::Str(flow.process_name.clone()),
            Column::Direction => SortKey::Str(flow.direction.clone()),
            Column::Protocol => SortKey::Str(flow.protocol.to_string()),
            Column::Source => SortKey::Str(format!("{}:{}", flow.local_ip, flow.local_port)),
            Column::Dest => SortKey::Str(format!("{}:{}", flow.remote_ip, flow.remote_port)),
            Column::Bytes => SortKey::U64(flow.metrics.total_bytes()),
            Column::Duration => SortKey::F64(flow.metrics.duration_seconds()),
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes() {
        assert_eq!(FlowTableWidget::format_bytes(0), "0 B");
        assert_eq!(FlowTableWidget::format_bytes(500), "500 B");
        assert_eq!(FlowTableWidget::format_bytes(1500), "1.5 KB");
        assert_eq!(FlowTableWidget::format_bytes(1_500_000), "1.4 MB");
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(FlowTableWidget::format_duration(0.5), "500 ms");
        assert_eq!(FlowTableWidget::format_duration(30.0), "30.0 s");
        assert_eq!(FlowTableWidget::format_duration(120.0), "2m 0s");
        assert_eq!(FlowTableWidget::format_duration(3725.0), "1h 2m");
    }
}
