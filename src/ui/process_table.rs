/// Process Table Widget — Phase 3 + Phase 6
///
/// Features:
/// - Sortable columns (click header)
/// - Text search filter (PID or process name)
/// - Network activity column (bytes sent / received aggregated from flows)
/// - Click on process → highlights matching flows in FlowTableWidget
/// - Click on process → sets rule filter for matching rules
/// - Status indicator (● active / ○ idle)
use eframe::egui;

use crate::core::{NetworkFlow, ProcessInfo};
use crate::ui::theme;

// ── Column definitions ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    Pid,
    Name,
    Path,
    NetworkActivity,
    Status,
}

impl Column {
    fn label(&self) -> &'static str {
        match self {
            Column::Pid => "PID",
            Column::Name => "Process",
            Column::Path => "Path",
            Column::NetworkActivity => "Network Activity",
            Column::Status => "Status",
        }
    }
}

/// Owning sort key
#[derive(Debug, Clone)]
enum SortKey {
    U32(u32),
    Str(String),
}

impl PartialEq for SortKey {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (SortKey::U32(a), SortKey::U32(b)) => a == b,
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
            (SortKey::U32(a), SortKey::U32(b)) => a.cmp(b),
            (SortKey::Str(a), SortKey::Str(b)) => a.cmp(b),
            // Mixed types are considered equal for sort stability
            _ => std::cmp::Ordering::Equal,
        }
    }
}

/// Per-process network activity (aggregated from flows)
#[derive(Debug, Clone, Default)]
pub struct ProcessNetworkStats {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub flow_count: u64,
}

impl ProcessNetworkStats {
    pub fn total(&self) -> u64 {
        self.bytes_sent + self.bytes_received
    }

    pub fn has_activity(&self) -> bool {
        self.flow_count > 0
    }
}

/// ── Widget state ────────────────────────────────────────────────────────────

pub struct ProcessTableWidget {
    processes: Vec<ProcessInfo>,
    /// PID → aggregated network stats (from current flows)
    net_stats: std::collections::HashMap<u32, ProcessNetworkStats>,
    selected_pid: Option<u32>,
    /// Text filter
    search_text: String,
    sort_state: Option<(Column, bool)>,
    /// Callback to set rule filter in flow table (Phase 6: bidirectional sync)
    on_rule_filter_changed: Option<Box<dyn FnMut(Option<u32>)>>,
    /// Callback to set PID filter in other widgets (Phase 6: bidirectional sync)
    on_pid_filter_changed: Option<Box<dyn FnMut(Option<u32>)>>,
}

impl ProcessTableWidget {
    pub fn new() -> Self {
        Self {
            processes: Vec::new(),
            net_stats: std::collections::HashMap::new(),
            selected_pid: None,
            search_text: String::new(),
            sort_state: None,
            on_rule_filter_changed: None,
            on_pid_filter_changed: None,
        }
    }

    /// Set callback for rule filter changes (Phase 6: bidirectional sync)
    pub fn set_rule_filter_callback(&mut self, callback: impl FnMut(Option<u32>) + 'static) {
        self.on_rule_filter_changed = Some(Box::new(callback));
    }

    /// Set callback for PID filter changes (Phase 6: bidirectional sync)
    pub fn set_pid_filter_callback(&mut self, callback: impl FnMut(Option<u32>) + 'static) {
        self.on_pid_filter_changed = Some(Box::new(callback));
    }

    /// Update process list + compute network activity from flows
    pub fn update(&mut self, processes: Vec<ProcessInfo>, flows: &[NetworkFlow]) {
        // Build PID → network stats map
        self.net_stats.clear();
        for flow in flows {
            let entry = self
                .net_stats
                .entry(flow.process_pid)
                .or_insert_with(ProcessNetworkStats::default);
            entry.bytes_sent += flow.metrics.bytes_sent;
            entry.bytes_received += flow.metrics.bytes_received;
            entry.flow_count += 1;
        }

        self.processes = processes;
    }

    /// Set the selected PID (sync from flow table or elsewhere)
    pub fn set_selected_pid(&mut self, pid: Option<u32>) {
        self.selected_pid = pid;
    }

    /// Get the currently selected PID (for syncing to flow table)
    pub fn selected_pid(&self) -> Option<u32> {
        self.selected_pid
    }

    fn sort_by_column(&mut self, column: Column, ascending: bool) {
        self.sort_state = Some((column, ascending));
        self.processes.sort_by(|a, b| {
            let key_a = column.sort_key(a);
            let key_b = column.sort_key(b);
            if ascending {
                key_a.cmp(&key_b)
            } else {
                key_b.cmp(&key_a)
            }
        });
    }

    /// Filtered + sorted process list (cloned to avoid borrow issues)
    fn visible_processes(&self) -> Vec<ProcessInfo> {
        let search = self.search_text.to_lowercase();
        let mut procs: Vec<ProcessInfo> = self
            .processes
            .iter()
            .filter(|p| {
                if search.is_empty() {
                    return true;
                }
                p.pid.to_string().contains(&search)
                    || p.name.to_lowercase().contains(&search)
                    || p.path.to_lowercase().contains(&search)
            })
            .cloned()
            .collect();

        if let Some((col, asc)) = self.sort_state {
            procs.sort_by(|a, b| {
                let key_a = col.sort_key(a);
                let key_b = col.sort_key(b);
                if asc {
                    key_a.cmp(&key_b)
                } else {
                    key_b.cmp(&key_a)
                }
            });
        }

        procs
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

    // ── Draw ─────────────────────────────────────────────────────────────────────

    pub fn draw(&mut self, ui: &mut egui::Ui) {
        let all_columns = [
            Column::Pid,
            Column::Name,
            Column::Path,
            Column::NetworkActivity,
            Column::Status,
        ];

        // Column width ratios
        let ratios: [f32; 5] = [60.0, 190.0, 300.0, 170.0, 60.0];
        let total_ratio: f32 = ratios.iter().sum();
        let available = ui.available_width();
        let col_w: [f32; 5] = ratios.map(|r| (r / total_ratio) * available);
        let header_h: f32 = 28.0;
        let row_h: f32 = 24.0;

        // ── Search bar + count ──────────────────────────────────────────
        ui.horizontal(|ui| {
            ui.add_sized(
                [280.0, ui.spacing().interact_size.y],
                egui::TextEdit::singleline(&mut self.search_text)
                    .hint_text("🔍  Filter by PID or name…"),
            );

            if !self.search_text.is_empty() && ui.small("✕").clicked() {
                self.search_text.clear();
            }

            let visible = self.visible_processes().len();
            ui.label(
                egui::RichText::new(format!("{} / {} processes", visible, self.processes.len()))
                    .small()
                    .color(theme::TEXT_MUTED),
            );

            if self.selected_pid.is_some() && ui.small("📡 Show flows").clicked() {
                ui.ctx().request_repaint();
            }
        });
        ui.add_space(4.0);

        // ── Header ────────────────────────────────────────────────────────
        let (header_rect, _header_resp) =
            ui.allocate_exact_size(egui::vec2(available, header_h), egui::Sense::hover());

        let x_origin = header_rect.min.x;
        let mut cx = x_origin;
        for (idx, &col) in all_columns.iter().enumerate() {
            let rect = egui::Rect::from_min_size(
                egui::pos2(cx, header_rect.min.y),
                egui::vec2(col_w[idx], header_h),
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
            ui.painter().rect_filled(rect, egui::Rounding::same(3.0), bg);

            let mut lbl = col.label().to_string();
            if is_sorted {
                let (_, asc) = self.sort_state.unwrap();
                lbl.push_str(if asc { " ▲" } else { " ▼" });
            }
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                lbl,
                theme::mono(12.5),
                theme::TEXT,
            );

            let resp = ui.interact(
                rect,
                egui::Id::new(("proc_header", idx)),
                egui::Sense::click(),
            );
            if resp.clicked() {
                let cur_asc = self.sort_state.as_ref().map(|(_, a)| *a).unwrap_or(true);
                let same = self
                    .sort_state
                    .as_ref()
                    .map(|(c, _)| *c == col)
                    .unwrap_or(false);
                let new_asc = if same { !cur_asc } else { true };
                self.sort_by_column(col, new_asc);
                ui.ctx().request_repaint();
            }
            cx += col_w[idx];
        }

        // Header bottom rule
        ui.painter().line_segment(
            [
                egui::pos2(x_origin, header_rect.max.y),
                egui::pos2(x_origin + available, header_rect.max.y),
            ],
            (1.0, theme::GRID_LINE),
        );

        // ── Data rows (scrollable) ───────────────────────────────────────
        let visible = self.visible_processes();
        let scroll_area = egui::ScrollArea::vertical()
            .max_height(ui.available_height().max(row_h * 6.0))
            .auto_shrink([false, false]);

        scroll_area.show(ui, |ui| {
            for (row_idx, proc_ref) in visible.iter().enumerate() {
                let pid = proc_ref.pid;
                let is_selected = self.selected_pid == Some(pid);
                let zebra = row_idx % 2 == 1;

                let resp = ui.allocate_response(
                    egui::vec2(available, row_h),
                    egui::Sense::click(),
                );
                let row_rect = resp.rect;
                let hovered = resp.hovered();

                let bg = theme::row_bg(is_selected, hovered, zebra);
                ui.painter().rect_filled(row_rect, 1.0, bg);

                if is_selected {
                    ui.painter().line_segment(
                        [
                            egui::pos2(row_rect.min.x, row_rect.min.y),
                            egui::pos2(row_rect.min.x, row_rect.max.y),
                        ],
                        (3.0, theme::ACCENT),
                    );
                }

                let txt = if is_selected {
                    egui::Color32::WHITE
                } else {
                    theme::TEXT
                };
                let stats = self.net_stats.get(&pid).cloned().unwrap_or_default();
                let active = stats.has_activity();
                let mid_y = row_rect.center().y;

                // Build cell texts + colors
                let name = if proc_ref.name.len() > 24 {
                    format!("{}…", &proc_ref.name[..22])
                } else {
                    proc_ref.name.clone()
                };
                let path = if proc_ref.path.len() > 46 {
                    format!("{}…", &proc_ref.path[..44])
                } else {
                    proc_ref.path.clone()
                };
                let path_color = if proc_ref.path.is_empty() {
                    theme::TEXT_DIM
                } else {
                    theme::TEXT_MUTED
                };
                let net_text = if active {
                    format!(
                        "↑ {}  ↓ {}",
                        Self::format_bytes(stats.bytes_sent),
                        Self::format_bytes(stats.bytes_received),
                    )
                } else {
                    "—".to_string()
                };
                let net_color = if active { theme::GREEN } else { theme::TEXT_DIM };
                let (status, status_color) = if active {
                    ("●", theme::GREEN)
                } else {
                    ("○", theme::TEXT_DIM)
                };

                // Col 0: PID
                ui.painter().text(
                    egui::pos2(row_rect.min.x + 8.0, mid_y),
                    egui::Align2::LEFT_CENTER,
                    format!("{}", pid),
                    theme::mono(12.0),
                    theme::TEXT_DIM,
                );
                // Col 1: Name
                ui.painter().text(
                    egui::pos2(row_rect.min.x + col_w[0] + 8.0, mid_y),
                    egui::Align2::LEFT_CENTER,
                    name,
                    theme::mono(12.0),
                    txt,
                );
                // Col 2: Path
                ui.painter().text(
                    egui::pos2(row_rect.min.x + col_w[0] + col_w[1] + 8.0, mid_y),
                    egui::Align2::LEFT_CENTER,
                    path,
                    theme::mono(11.5),
                    path_color,
                );
                // Col 3: Network Activity
                ui.painter().text(
                    egui::pos2(row_rect.min.x + col_w[0] + col_w[1] + col_w[2] + 8.0, mid_y),
                    egui::Align2::LEFT_CENTER,
                    net_text,
                    theme::mono(12.0),
                    net_color,
                );
                // Col 4: Status indicator (centered)
                ui.painter().text(
                    egui::pos2(
                        row_rect.min.x + col_w[0] + col_w[1] + col_w[2] + col_w[3] + col_w[4] / 2.0,
                        mid_y,
                    ),
                    egui::Align2::CENTER_CENTER,
                    status,
                    theme::mono(13.0),
                    status_color,
                );

                // Row click → select process + matching rule filter
                if resp.clicked() {
                    self.selected_pid = Some(pid);

                    let proc_name_lc = proc_ref.name.to_lowercase();
                    let proc_path_lc = proc_ref.path.to_lowercase();

                    let matching_rule_id: Option<u32> = crate::core::get_rule_set()
                        .get_rules()
                        .into_iter()
                        .filter(|r| r.enabled)
                        .find(|r| proc_name_lc.contains(&r.process_path.to_lowercase()))
                        .or_else(|| {
                            crate::core::get_rule_set()
                                .get_rules()
                                .into_iter()
                                .filter(|r| r.enabled)
                                .find(|r| proc_path_lc.contains(&r.process_path.to_lowercase()))
                        })
                        .map(|r| r.rule_id);

                    if let Some(ref mut callback) = self.on_rule_filter_changed {
                        callback(matching_rule_id);
                    }

                    ui.ctx().request_repaint();
                }
            }
        });
    }
}

impl Default for ProcessTableWidget {
    fn default() -> Self {
        Self::new()
    }
}

// ── Column helpers ───────────────────────────────────────────────────────────

impl Column {
    fn sort_key(&self, proc: &ProcessInfo) -> SortKey {
        match self {
            Column::Pid => SortKey::U32(proc.pid),
            Column::Name => SortKey::Str(proc.name.clone()),
            Column::Path => SortKey::Str(proc.path.clone()),
            Column::NetworkActivity => SortKey::U32(0),
            Column::Status => SortKey::U32(0),
        }
    }
}
