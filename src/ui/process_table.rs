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

    fn row_bg(is_selected: bool) -> egui::Color32 {
        if is_selected {
            egui::Color32::from_rgb(50, 75, 130)
        } else {
            egui::Color32::from_rgb(30, 32, 38)
        }
    }

    fn row_text(is_selected: bool) -> egui::Color32 {
        if is_selected {
            egui::Color32::WHITE
        } else {
            egui::Color32::from_rgb(210, 215, 225)
        }
    }

    // ── Draw ──────────────────────────────────────────────────────────────

    pub fn draw(&mut self, ui: &mut egui::Ui) {
        let all_columns = [
            Column::Pid,
            Column::Name,
            Column::Path,
            Column::NetworkActivity,
            Column::Status,
        ];

        // Column width ratios
        let ratios: [f32; 5] = [55.0, 180.0, 280.0, 160.0, 50.0];
        let total_ratio: f32 = ratios.iter().sum();
        let available = ui.available_width();
        let col_w: [f32; 5] = ratios.map(|r| (r / total_ratio) * available);
        let header_h: f32 = 24.0;
        let row_h: f32 = 22.0;

        // ── Search bar + header row ───────────────────────────────────────
        ui.horizontal(|ui| {
            // Search field using TextEdit::singleline
            ui.add_sized(
                [260.0, ui.spacing().interact_size.y],
                egui::TextEdit::singleline(&mut self.search_text)
                    .hint_text("🔍 Filter by PID or name…"),
            );

            if !self.search_text.is_empty() {
                if ui.small("✕").clicked() {
                    self.search_text.clear();
                }
            }

            let visible = self.visible_processes().len();
            ui.label(format!("{} / {} processes", visible, self.processes.len()));

            // "View all flows" button when a process is selected
            if self.selected_pid.is_some() {
                if ui.small("📡 Show flows").clicked() {
                    ui.ctx().request_repaint();
                }
            }
        });
        ui.separator();

        // ── Header ────────────────────────────────────────────────────────
        let (header_rect, _header_resp) =
            ui.allocate_exact_size(egui::vec2(available, header_h), egui::Sense::hover());

        let mut cx = header_rect.min.x;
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
                egui::Color32::from_rgb(50, 70, 110)
            } else {
                egui::Color32::from_rgb(40, 42, 50)
            };
            ui.painter().rect_filled(rect, 2.0, bg);

            let mut lbl = col.label().to_string();
            if is_sorted {
                let (_, asc) = self.sort_state.unwrap();
                lbl.push_str(if asc { " ▲" } else { " ▼" });
            }
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                lbl,
                egui::FontId::new(10.0, egui::FontFamily::Monospace),
                egui::Color32::from_rgb(180, 190, 210),
            );

            // Click to sort
            let resp = ui.interact(
                rect,
                egui::Id::new(format!("sort_{}", idx as u32)),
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

            ui.painter().line_segment(
                [
                    egui::pos2(cx + col_w[idx], header_rect.min.y),
                    egui::pos2(cx + col_w[idx], header_rect.max.y),
                ],
                (1.0, egui::Color32::from_rgb(60, 65, 80)),
            );
            cx += col_w[idx];
        }

        // ── Data rows ─────────────────────────────────────────────────────
        let visible = self.visible_processes();
        let mut ry = header_rect.max.y;
        let x_origin = header_rect.min.x;

        for proc_ref in &visible {
            let pid = proc_ref.pid;
            let is_selected = self.selected_pid == Some(pid);
            let y0 = ry;

            let row_rect =
                egui::Rect::from_min_size(egui::pos2(x_origin, ry), egui::vec2(available, row_h));

            ui.painter()
                .rect_filled(row_rect, 1.0, Self::row_bg(is_selected));

            if is_selected {
                ui.painter().line_segment(
                    [
                        egui::pos2(row_rect.min.x, row_rect.min.y),
                        egui::pos2(row_rect.min.x, row_rect.max.y),
                    ],
                    (2.0, egui::Color32::from_rgb(100, 160, 255)),
                );
            }

            let txt = Self::row_text(is_selected);
            let stats = self.net_stats.get(&pid).cloned().unwrap_or_default();

            // Col 0: PID
            let x0 = x_origin;
            ui.painter().text(
                egui::pos2(x0 + 6.0, ry + row_h / 2.0),
                egui::Align2::LEFT_CENTER,
                format!("{}", pid),
                egui::FontId::new(10.0, egui::FontFamily::Monospace),
                txt,
            );

            // Col 1: Name
            let x1 = x0 + col_w[0];
            let name = if proc_ref.name.len() > 22 {
                format!("{}..", &proc_ref.name[..19])
            } else {
                proc_ref.name.clone()
            };
            ui.painter().text(
                egui::pos2(x1 + 6.0, ry + row_h / 2.0),
                egui::Align2::LEFT_CENTER,
                name,
                egui::FontId::new(10.0, egui::FontFamily::Monospace),
                txt,
            );

            // Col 2: Path
            let x2 = x1 + col_w[1];
            let path = if proc_ref.path.len() > 42 {
                format!("{}..", &proc_ref.path[..39])
            } else {
                proc_ref.path.clone()
            };
            let path_color = if proc_ref.path.is_empty() {
                egui::Color32::from_rgb(100, 100, 120)
            } else {
                txt
            };
            ui.painter().text(
                egui::pos2(x2 + 6.0, ry + row_h / 2.0),
                egui::Align2::LEFT_CENTER,
                path,
                egui::FontId::new(10.0, egui::FontFamily::Monospace),
                path_color,
            );

            // Col 3: Network Activity
            let x3 = x2 + col_w[2];
            let net_text = if stats.has_activity() {
                format!(
                    "↑ {}  ↓ {}",
                    Self::format_bytes(stats.bytes_sent),
                    Self::format_bytes(stats.bytes_received),
                )
            } else {
                "—".to_string()
            };
            let net_color = if stats.has_activity() {
                egui::Color32::from_rgb(130, 220, 130)
            } else {
                egui::Color32::from_rgb(80, 80, 100)
            };
            ui.painter().text(
                egui::pos2(x3 + 6.0, ry + row_h / 2.0),
                egui::Align2::LEFT_CENTER,
                net_text,
                egui::FontId::new(10.0, egui::FontFamily::Monospace),
                net_color,
            );

            // Col 4: Status indicator
            let x4 = x3 + col_w[3];
            let status = if stats.has_activity() { "●" } else { "○" };
            let status_color = if stats.has_activity() {
                egui::Color32::from_rgb(100, 255, 100)
            } else {
                egui::Color32::from_rgb(80, 80, 100)
            };
            ui.painter().text(
                egui::pos2(x4 + col_w[4] / 2.0, ry + row_h / 2.0),
                egui::Align2::CENTER_CENTER,
                status,
                egui::FontId::new(12.0, egui::FontFamily::Monospace),
                status_color,
            );

            // Column separators
            let mut sx = x_origin;
            for &w in &col_w {
                sx += w;
                ui.painter().line_segment(
                    [egui::pos2(sx, y0), egui::pos2(sx, y0 + row_h)],
                    (0.5, egui::Color32::from_rgb(55, 58, 70)),
                );
            }

            // Row click → select process AND set rule filter (Phase 6)
            let resp = ui.interact(row_rect, egui::Id::new(pid), egui::Sense::click());
            if resp.clicked() {
                self.selected_pid = Some(pid);

                // Find matching rule for this process
                let proc_name = &self
                    .processes
                    .iter()
                    .find(|p| p.pid == pid)
                    .map(|p| p.name.to_lowercase());
                let proc_path = &self
                    .processes
                    .iter()
                    .find(|p| p.pid == pid)
                    .map(|p| p.path.to_lowercase());

                let matching_rule_id: Option<u32> = crate::core::get_rule_set()
                    .get_rules()
                    .into_iter()
                    .filter(|r| r.enabled)
                    .find(|r| {
                        if let Some(ref name) = proc_name {
                            name.contains(&r.process_path.to_lowercase())
                        } else {
                            false
                        }
                    })
                    .or_else(|| {
                        if let Some(ref path) = proc_path {
                            crate::core::get_rule_set()
                                .get_rules()
                                .into_iter()
                                .filter(|r| r.enabled)
                                .find(|r| path.contains(&r.process_path.to_lowercase()))
                        } else {
                            None
                        }
                    })
                    .map(|r| r.rule_id);

                if let Some(ref mut callback) = self.on_rule_filter_changed {
                    callback(matching_rule_id);
                }

                ui.ctx().request_repaint();
            }

            ry += row_h;
        }

        // Bottom border
        ui.painter().line_segment(
            [
                egui::pos2(x_origin, ry),
                egui::pos2(x_origin + available, ry),
            ],
            (1.0, egui::Color32::from_rgb(60, 65, 80)),
        );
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
