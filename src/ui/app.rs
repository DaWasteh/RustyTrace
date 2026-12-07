//! Main RustyTrace application shell.
use crate::config::AppConfig;
use crate::telemetry::{HubCommand, TelemetryHub};
use crate::trace_file::TraceFile;
use crate::tricorder::autostart::StartupMode;
use crate::tricorder::config::{SavedWindowPlacement, TricorderThemeMode};
use crate::tricorder::tray::{sync_native_titlebar_theme, SystemTrayController, TrayAction};
use crate::types::{GraphStyle, RuleAction, ThemeKind, TimeAxisMode, TricorderTimeWindow};
use crate::ui::charts::{
    badge_pill, format_bytes, format_rate_compact, graph_style_picker, paint_sparkline_log,
    time_axis_toggle, TMOG_LINEAR_SPAN_SECS, TMOG_LOG_KNEE_SECS, TMOG_MIN_LOG_SPAN_SECS,
};
use crate::ui::connections_view::ConnectionsViewState;
use crate::ui::dashboard::DashboardState;
use crate::ui::flight_recorder_view::FlightRecorderViewState;
use crate::ui::performance_view::PerformanceViewState;
use crate::ui::processes_view::ProcessesViewState;
use crate::ui::rules_view::{RuleEditorModal, RulesViewState};
use crate::ui::system_views::SystemViewsState;
use crate::ui::theme::{apply_palette, mono, prop, with_alpha, ThemePalette};
use crate::ui::traffic_graph::TrafficGraphState;
use crate::ui::tricorder_view::TricorderViewState;
use eframe::egui::{self, Color32, Rounding, Sense, Stroke, Vec2};
use std::time::{Duration, Instant};

/// All diagnostic & control views grouped cleanly across Network Control and System (TMOG).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavView {
    // NETWORK & CONTROL
    Dashboard,
    TrafficGraph,
    Connections,
    Rules,
    // SYSTEM (TMOG)
    Tricorder,
    Processes,
    Performance,
    FlightRecorder,
    AppHistory,
    Services,
    StartupApps,
    StorageSmart,
    UsersApps,
    HardwareBench,
}

impl NavView {
    pub const NETWORK_GROUP: &'static [NavView] = &[
        NavView::Dashboard,
        NavView::TrafficGraph,
        NavView::Connections,
        NavView::Rules,
    ];

    pub const SYSTEM_GROUP: &'static [NavView] = &[
        NavView::Tricorder,
        NavView::Processes,
        NavView::Performance,
        NavView::FlightRecorder,
        NavView::AppHistory,
        NavView::Services,
        NavView::StartupApps,
        NavView::StorageSmart,
        NavView::UsersApps,
        NavView::HardwareBench,
    ];

    pub fn glyph(self) -> &'static str {
        match self {
            NavView::Dashboard => "◆",
            NavView::TrafficGraph => "↔",
            NavView::Connections => "≡",
            NavView::Rules => "■",
            NavView::Tricorder => "◈",
            NavView::Processes => "▸",
            NavView::Performance => "▲",
            NavView::FlightRecorder => "●",
            NavView::AppHistory => "◷",
            NavView::Services => "▪",
            NavView::StartupApps => "↗",
            NavView::StorageSmart => "▤",
            NavView::UsersApps => "◎",
            NavView::HardwareBench => "◇",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            NavView::Dashboard => "Dashboard",
            NavView::TrafficGraph => "Traffic Graph",
            NavView::Connections => "Connections",
            NavView::Rules => "Firewall Rules",
            NavView::Tricorder => "System Tricorder",
            NavView::Processes => "Processes",
            NavView::Performance => "Performance",
            NavView::FlightRecorder => "Flight Recorder",
            NavView::AppHistory => "App History",
            NavView::Services => "Services",
            NavView::StartupApps => "Startup Apps",
            NavView::StorageSmart => "Storage & SMART",
            NavView::UsersApps => "Users & Apps",
            NavView::HardwareBench => "Info & Bench",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            NavView::Dashboard => "System & network overview",
            NavView::TrafficGraph => "App-to-destination flow map & charts",
            NavView::Connections => "Live sockets, quick block, DNS cache & matcher",
            NavView::Rules => "Permanent & temporary kernel firewall rules",
            NavView::Tricorder => "30 FPS customizable hardware tiles",
            NavView::Processes => "Process manager & socket inspector",
            NavView::Performance => "CPU, memory, GPU, network & disk",
            NavView::FlightRecorder => "Rolling history & spike replay",
            NavView::AppHistory => "Cumulative per-app resource totals",
            NavView::Services => "Background OS services",
            NavView::StartupApps => "Login startup items",
            NavView::StorageSmart => "Volumes, SMART health & disk treemap",
            NavView::UsersApps => "Active sessions & installed software",
            NavView::HardwareBench => "Hardware info & benchmarks",
        }
    }
}

pub struct RustyTraceApp {
    config: AppConfig,
    palette: ThemePalette,
    hub: TelemetryHub,
    active_view: NavView,
    loaded_trace: Option<TraceFile>,
    started_at: Instant,

    // View states
    dashboard_state: DashboardState,
    graph_state: TrafficGraphState,
    conn_state: ConnectionsViewState,
    rules_state: RulesViewState,
    rule_modal: RuleEditorModal,
    proc_state: ProcessesViewState,
    perf_state: PerformanceViewState,
    flight_state: FlightRecorderViewState,
    sys_state: SystemViewsState,
    tricorder_state: TricorderViewState,

    // System tray & startup placement (System Tricorder options)
    tray: SystemTrayController,
    startup_mode: Option<StartupMode>,
    startup_mode_applied: bool,
    pending_startup_queue: bool,
    pre_tray_maximized: bool,
    force_quit: bool,
    last_titlebar_dark: Option<bool>,
    last_window_rect: Option<(Option<f32>, Option<f32>, f32, f32, bool)>,
    frame_counter: u64,
    update_backup_cleaned: bool,
    last_tray_retry: Instant,

    // Shell modals / mini-mode / TMOG window modes
    show_settings: bool,
    settings_tab: SettingsTab,
    settings_autostart: SettingsAutostartDraft,
    updater: crate::tricorder::updater::UpdateChecker,
    show_debug_console: bool,
    debug_filter_level: Option<crate::diagnostics::LogLevel>,
    debug_search: String,
    debug_auto_scroll: bool,
    mini_mode: bool,
    perf_summary_mode: bool,
    paused_ui: bool,
    frozen_snap: Option<std::sync::Arc<crate::telemetry::TelemetrySnapshot>>,
    show_run_task: bool,
    run_task_input: String,
    run_task_elevated: bool,
    last_always_on_top: Option<bool>,
    saved_window_size: Vec2,
    dismissed_feedback_ts: u64,
    local_toast: Option<(Instant, bool, String)>,
    /// Optional automated screenshot tour directory (used by `--capture-tour <dir>`).
    capture_tour: Option<CaptureTourState>,
    last_applied_theme: Option<ThemeKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SettingsTab {
    #[default]
    General,
    About,
}

struct SettingsAutostartDraft {
    enabled: bool,
    elevated: bool,
    mode: crate::tricorder::config::AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    os_kind: crate::tricorder::autostart::AutostartKind,
    error_text: Option<String>,
}

impl Default for SettingsAutostartDraft {
    fn default() -> Self {
        Self {
            enabled: false,
            elevated: false,
            mode: crate::tricorder::config::AutostartMode::Normal,
            open_tricorder: false,
            delay_secs: 0,
            os_kind: crate::tricorder::autostart::AutostartKind::None,
            error_text: None,
        }
    }
}

struct CaptureTourState {
    dir: std::path::PathBuf,
    steps: Vec<(&'static str, NavView, ThemeKind, bool)>,
    index: usize,
    stage: u8, // 0 = wait warmup, 1 = requested screenshot
    stage_since: Instant,
    orig_theme: ThemeKind,
    orig_tc_theme: TricorderThemeMode,
    orig_flight_gpu_mode: crate::types::FlightGpuDisplayMode,
}

impl RustyTraceApp {
    pub fn new(cc: &eframe::CreationContext<'_>, trace_file: Option<TraceFile>) -> Self {
        Self::new_with_startup(cc, trace_file, None, None, None, None, false)
    }

    pub fn new_with_options(
        cc: &eframe::CreationContext<'_>,
        trace_file: Option<TraceFile>,
        initial_view_override: Option<NavView>,
        theme_override: Option<ThemeKind>,
        capture_tour_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self::new_with_startup(
            cc,
            trace_file,
            initial_view_override,
            theme_override,
            capture_tour_dir,
            None,
            false,
        )
    }

    pub fn new_with_startup(
        cc: &eframe::CreationContext<'_>,
        trace_file: Option<TraceFile>,
        initial_view_override: Option<NavView>,
        theme_override: Option<ThemeKind>,
        capture_tour_dir: Option<std::path::PathBuf>,
        startup_mode: Option<StartupMode>,
        run_startup_queue: bool,
    ) -> Self {
        let mut config = AppConfig::load().unwrap_or_default();
        let orig_theme = config.theme;
        if let Some(t) = theme_override {
            config.theme = t;
        }
        let palette = ThemePalette::from_kind(config.theme);
        apply_palette(&cc.egui_ctx, &palette);
        let safe_scale = if config.ui_scale.is_finite() {
            config.ui_scale.clamp(0.7, 2.2)
        } else {
            1.0
        };
        config.ui_scale = safe_scale;
        cc.egui_ctx.set_zoom_factor(safe_scale);

        let hub = TelemetryHub::start(&config);
        let initial_view = initial_view_override.unwrap_or(if trace_file.is_some() {
            NavView::Connections
        } else {
            NavView::Dashboard
        });

        let mut conn_state = ConnectionsViewState::default();
        conn_state.show_listening = config.show_listening_sockets;
        conn_state.show_loopback = config.show_loopback;

        let tricorder_state = TricorderViewState::new();
        let orig_tc_theme = tricorder_state.config.theme_mode();
        let orig_flight_gpu_mode = config.flight_gpu_display_mode;
        let capture_tour = capture_tour_dir.map(|dir| {
            let _ = std::fs::create_dir_all(&dir);
            CaptureTourState {
                dir,
                steps: vec![
                    ("01_dashboard_obsidian", NavView::Dashboard, ThemeKind::ObsidianDark, false),
                    ("02_traffic_graph", NavView::TrafficGraph, ThemeKind::ObsidianDark, false),
                    ("03_connections", NavView::Connections, ThemeKind::ObsidianDark, false),
                    ("04_rules_modal", NavView::Rules, ThemeKind::ObsidianDark, true),
                    ("05_processes", NavView::Processes, ThemeKind::ObsidianDark, false),
                    ("06_performance_cores", NavView::Performance, ThemeKind::ObsidianDark, false),
                    ("07_flight_recorder", NavView::FlightRecorder, ThemeKind::ObsidianDark, false),
                    ("08_dashboard_phosphor", NavView::Dashboard, ThemeKind::PhosphorGreen, false),
                    ("09_dashboard_light", NavView::Dashboard, ThemeKind::DaylightLight, false),
                    ("10_tricorder_dark", NavView::Tricorder, ThemeKind::ObsidianDark, false),
                    ("11_tricorder_edit", NavView::Tricorder, ThemeKind::ObsidianDark, true),
                    ("12_tricorder_light", NavView::Tricorder, ThemeKind::DaylightLight, false),
                    ("13_conn_inspector", NavView::Connections, ThemeKind::ObsidianDark, false),
                    ("14_conn_dns_cache", NavView::Connections, ThemeKind::ObsidianDark, false),
                    ("15_conn_domain_matcher", NavView::Connections, ThemeKind::ObsidianDark, false),
                    ("16_rules_whatif", NavView::Rules, ThemeKind::ObsidianDark, false),
                    ("17_rules_import_blocklist", NavView::Rules, ThemeKind::ObsidianDark, false),
                    ("18_rules_import_presets_light", NavView::Rules, ThemeKind::DaylightLight, false),
                    ("19_proc_inspector", NavView::Processes, ThemeKind::ObsidianDark, false),
                    ("20_perf_memory_bar", NavView::Performance, ThemeKind::ObsidianDark, false),
                    ("21_perf_gpu_vram", NavView::Performance, ThemeKind::ObsidianDark, false),
                    ("22_perf_single_disk", NavView::Performance, ThemeKind::ObsidianDark, false),
                    ("23_flight_marker", NavView::FlightRecorder, ThemeKind::ObsidianDark, false),
                    ("24_mini_mode", NavView::Dashboard, ThemeKind::ObsidianDark, false),
                    ("25_proc_affinity_modal", NavView::Processes, ThemeKind::ObsidianDark, false),
                    ("26_proc_affinity_modal_light", NavView::Processes, ThemeKind::DaylightLight, false),
                    ("27_startup_sequence_dark", NavView::StartupApps, ThemeKind::ObsidianDark, false),
                    ("28_startup_add_modal_dark", NavView::StartupApps, ThemeKind::ObsidianDark, false),
                    ("29_startup_add_modal_light", NavView::StartupApps, ThemeKind::DaylightLight, false),
                    ("30_startup_os_entries_light", NavView::StartupApps, ThemeKind::DaylightLight, false),
                    ("31_tricorder_options_dark", NavView::Tricorder, ThemeKind::ObsidianDark, false),
                    ("32_tricorder_options_light", NavView::Tricorder, ThemeKind::DaylightLight, false),
                    ("33_settings_autostart_dark", NavView::Dashboard, ThemeKind::ObsidianDark, false),
                    ("34_settings_autostart_light", NavView::Dashboard, ThemeKind::DaylightLight, false),
                    ("35_settings_about_uptodate_dark", NavView::Dashboard, ThemeKind::ObsidianDark, false),
                    ("36_settings_about_update_dark", NavView::Dashboard, ThemeKind::ObsidianDark, false),
                    ("37_settings_about_update_light", NavView::Dashboard, ThemeKind::DaylightLight, false),
                    ("38_flight_gpu_combined_dark", NavView::FlightRecorder, ThemeKind::ObsidianDark, false),
                    ("39_flight_gpu_separate_dark", NavView::FlightRecorder, ThemeKind::ObsidianDark, false),
                    ("40_flight_gpu_separate_light", NavView::FlightRecorder, ThemeKind::DaylightLight, false),
                    ("41_flight_archive_dark", NavView::FlightRecorder, ThemeKind::ObsidianDark, false),
                    ("42_flight_archive_light", NavView::FlightRecorder, ThemeKind::DaylightLight, false),
                ],
                index: 0,
                stage: 0,
                stage_since: Instant::now(),
                orig_theme,
                orig_tc_theme,
                orig_flight_gpu_mode,
            }
        });

        let mut tray = SystemTrayController::new();
        if tricorder_state.config.minimize_to_tray
            || tricorder_state.config.close_to_tray
            || matches!(startup_mode, Some(StartupMode::Tray))
        {
            let _ = tray.set_icon_visible(true);
        }

        Self {
            palette,
            last_applied_theme: Some(config.theme),
            config,
            hub,
            active_view: initial_view,
            loaded_trace: trace_file,
            started_at: Instant::now(),
            dashboard_state: DashboardState::default(),
            graph_state: TrafficGraphState::default(),
            conn_state,
            rules_state: RulesViewState::default(),
            rule_modal: RuleEditorModal::default(),
            proc_state: ProcessesViewState::default(),
            perf_state: PerformanceViewState::default(),
            flight_state: FlightRecorderViewState::default(),
            sys_state: SystemViewsState::default(),
            tricorder_state,
            tray,
            startup_mode,
            startup_mode_applied: false,
            pending_startup_queue: run_startup_queue && capture_tour.is_none(),
            pre_tray_maximized: false,
            force_quit: false,
            last_titlebar_dark: None,
            last_window_rect: None,
            frame_counter: 0,
            update_backup_cleaned: false,
            last_tray_retry: Instant::now(),
            show_settings: false,
            settings_tab: SettingsTab::General,
            settings_autostart: SettingsAutostartDraft::default(),
            updater: crate::tricorder::updater::UpdateChecker::new(),
            show_debug_console: false,
            debug_filter_level: None,
            debug_search: String::new(),
            debug_auto_scroll: true,
            mini_mode: false,
            perf_summary_mode: false,
            paused_ui: false,
            frozen_snap: None,
            show_run_task: false,
            run_task_input: String::new(),
            run_task_elevated: false,
            last_always_on_top: None,
            saved_window_size: Vec2::new(1440.0, 900.0),
            dismissed_feedback_ts: 0,
            local_toast: None,
            capture_tour,
        }
    }

    fn toggle_mini_mode(&mut self, ctx: &egui::Context) {
        self.mini_mode = !self.mini_mode;
        if self.mini_mode {
            if let Some(rect) = ctx.input(|i| i.viewport().inner_rect) {
                self.saved_window_size = rect.size().max(Vec2::new(1100.0, 720.0));
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(Vec2::new(320.0, 130.0)));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(360.0, 146.0)));
            if self.config.mini_mode_always_on_top {
                ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                    egui::WindowLevel::AlwaysOnTop,
                ));
            }
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                if self.config.always_on_top {
                    egui::WindowLevel::AlwaysOnTop
                } else {
                    egui::WindowLevel::Normal
                },
            ));
            self.last_always_on_top = Some(self.config.always_on_top);
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(Vec2::new(640.0, 360.0)));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(self.saved_window_size));
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        // Esc closes active modals/drawers even while a modal TextEdit has keyboard focus.
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.rule_modal.open {
                self.rule_modal.open = false;
                self.rule_modal.validation_error = None;
                return;
            }
            if self.rules_state.import_open {
                self.rules_state.import_open = false;
                return;
            }
            if self.proc_state.affinity_modal.is_some() {
                self.proc_state.affinity_modal = None;
                return;
            }
            if self.show_run_task {
                self.show_run_task = false;
                return;
            }
            if self.show_settings {
                self.show_settings = false;
                return;
            }
            if self.show_debug_console {
                self.show_debug_console = false;
                return;
            }
            if self.perf_summary_mode {
                self.perf_summary_mode = false;
                return;
            }
            if self.active_view == NavView::Tricorder
                && self.tricorder_state.focus_mode()
                && !self.tricorder_state.edit_mode
            {
                self.tricorder_state.set_focus_mode(false);
                return;
            }
        }

        // Ctrl+F focuses the active view's search box.
        let ctrl_f = ctx.input(|i| (i.modifiers.ctrl || i.modifiers.command) && i.key_pressed(egui::Key::F));
        if ctrl_f {
            match self.active_view {
                NavView::Connections => {
                    self.conn_state.sub_tab = crate::ui::connections_view::ConnSubTab::Connections;
                    self.conn_state.focus_search = true;
                }
                NavView::Rules => self.rules_state.focus_search = true,
                NavView::Processes => self.proc_state.focus_search = true,
                NavView::AppHistory => self.sys_state.focus_history_search = true,
                NavView::Services => self.sys_state.focus_svc_search = true,
                NavView::StartupApps => self.sys_state.focus_startup_search = true,
                NavView::UsersApps => {
                    self.sys_state.apps_tab_users = false;
                    self.sys_state.focus_apps_search = true;
                }
                _ => {}
            }
            return;
        }

        if ctx.wants_keyboard_input() {
            return;
        }
        let mut toggle_mini = false;
        let mut new_rule = false;
        let mut zoom_delta = 0.0f32;
        ctx.input(|i| {
            let ctrl = i.modifiers.ctrl || i.modifiers.command;
            if ctrl {
                if i.key_pressed(egui::Key::M) {
                    toggle_mini = true;
                } else if i.key_pressed(egui::Key::N) {
                    new_rule = true;
                } else if i.key_pressed(egui::Key::R) && i.modifiers.shift {
                    self.show_run_task = true;
                } else if i.key_pressed(egui::Key::T) {
                    self.active_view = NavView::Tricorder;
                } else if i.key_pressed(egui::Key::Num1) {
                    self.active_view = NavView::Dashboard;
                } else if i.key_pressed(egui::Key::Num2) {
                    self.active_view = NavView::TrafficGraph;
                } else if i.key_pressed(egui::Key::Num3) {
                    self.active_view = NavView::Connections;
                } else if i.key_pressed(egui::Key::Num4) {
                    self.active_view = NavView::Rules;
                } else if i.key_pressed(egui::Key::Num5) {
                    self.active_view = NavView::Processes;
                } else if i.key_pressed(egui::Key::Num6) {
                    self.active_view = NavView::Performance;
                } else if i.key_pressed(egui::Key::Num7) {
                    self.active_view = NavView::FlightRecorder;
                } else if i.key_pressed(egui::Key::Num8) {
                    self.active_view = NavView::Services;
                } else if i.key_pressed(egui::Key::Num9) {
                    self.active_view = NavView::StorageSmart;
                } else if i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals) {
                    zoom_delta = 0.1;
                } else if i.key_pressed(egui::Key::Minus) {
                    zoom_delta = -0.1;
                } else if i.key_pressed(egui::Key::Num0) {
                    self.config.ui_scale = 1.0;
                    let _ = self.config.save();
                }
            }
            if i.key_pressed(egui::Key::F12) {
                self.show_debug_console = !self.show_debug_console;
            }
        });
        if toggle_mini {
            self.toggle_mini_mode(ctx);
        }
        if new_rule {
            self.rule_modal.open_new(self.config.kill_existing_on_block);
        }
        if zoom_delta.abs() > 0.0 {
            let base = if self.config.ui_scale.is_finite() {
                self.config.ui_scale
            } else {
                1.0
            };
            self.config.ui_scale = (base + zoom_delta).clamp(0.7, 2.2);
            let _ = self.config.save();
        }
    }

    fn sync_tray_visibility(&mut self) {
        let want = self.tricorder_state.config.minimize_to_tray
            || self.tricorder_state.config.close_to_tray
            || self.tray.is_window_hidden();
        let _ = self.tray.set_icon_visible(want);
    }

    fn save_window_placement(&mut self) {
        let Some((x, y, w, h, maximized)) = self.last_window_rect else {
            return;
        };
        if w < 320.0 || h < 200.0 {
            return;
        }
        self.tricorder_state.config.window = Some(SavedWindowPlacement {
            x,
            y,
            width: w,
            height: h,
            placement: if maximized { "maximized" } else { "normal" }.to_string(),
        });
        let _ = self.tricorder_state.config.save_default();
    }

    fn hide_to_tray(&mut self, save_placement: bool) -> bool {
        if !self.tray.is_available() {
            return false;
        }
        if save_placement {
            self.pre_tray_maximized = self.tray.is_main_window_maximized();
            self.save_window_placement();
        }
        self.tray.hide_main_window()
    }

    fn restore_from_tray(&mut self) {
        let max = self.pre_tray_maximized;
        self.tray.restore_main_window(max);
        self.last_titlebar_dark = None;
        self.sync_tray_visibility();
    }

    fn handle_tray_and_lifecycle(&mut self, ctx: &egui::Context) {
        self.tray.capture_main_window();

        // Delayed post-startup rollback backup cleanup (5 s after GUI stays alive,
        // matching System Tricorder v2.8.0 / Updater.lean).
        if !self.update_backup_cleaned
            && self.capture_tour.is_none()
            && self.started_at.elapsed() >= Duration::from_secs(5)
        {
            self.update_backup_cleaned = true;
            crate::tricorder::updater::cleanup_stale_update_backup();
        }

        // Retry tray icon creation during early Windows logon if Explorer wasn't ready yet.
        let want_tray = self.tricorder_state.config.minimize_to_tray
            || self.tricorder_state.config.close_to_tray
            || self.tray.is_window_hidden();
        if want_tray
            && !self.tray.is_icon_visible()
            && self.tray.is_available()
            && self.capture_tour.is_none()
            && self.last_tray_retry.elapsed() >= Duration::from_secs(3)
        {
            self.last_tray_retry = Instant::now();
            let _ = self.tray.set_icon_visible(true);
        }

        if self.pending_startup_queue {
            let snap_now = self.hub.snapshot();
            if snap_now.tick >= 1 {
                self.pending_startup_queue = false;
                let qcfg = crate::core::startup_queue::StartupQueueConfig::load_default();
                if qcfg.auto_run_on_login && qcfg.enabled_count() > 0 {
                    match self
                        .hub
                        .startup_queue
                        .start_sequence(qcfg, snap_now.cpu_topology.clone())
                    {
                        Ok(n) => {
                            self.local_toast = Some((
                                Instant::now(),
                                true,
                                format!("Delayed autostart sequence started ({n} app(s))"),
                            ));
                        }
                        Err(e) => {
                            self.local_toast = Some((Instant::now(), false, e));
                        }
                    }
                }
            }
        }

        if !self.startup_mode_applied && self.frame_counter >= 2 {
            self.startup_mode_applied = true;
            if let Some(mode) = self.startup_mode {
                let tray_on = self.tricorder_state.config.minimize_to_tray
                    || self.tricorder_state.config.close_to_tray;
                match mode {
                    StartupMode::Tray => {
                        if !self.hide_to_tray(false) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                    }
                    StartupMode::Minimized => {
                        if !(tray_on && self.hide_to_tray(false)) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                    }
                    StartupMode::Maximized => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
                    }
                    StartupMode::Normal => {}
                }
            }
        }

        if !self.tray.is_window_hidden() && !self.tray.is_main_window_minimized() && !self.mini_mode
        {
            let maximized = self.tray.is_main_window_maximized();
            let zoom = ctx.zoom_factor();
            let z = if zoom.is_finite() && zoom > 0.1 { zoom } else { 1.0 };
            ctx.input(|i| {
                let vp = i.viewport();
                if let Some(inner) = vp.inner_rect {
                    // egui-winit divides logical viewport rects by `zoom_factor`; multiply back so
                    // restoring at `zoom_factor = 1.0` on startup never shrinks or drifts the window.
                    let w = (inner.width() * z).clamp(640.0, 7680.0);
                    let h = (inner.height() * z).clamp(360.0, 4320.0);
                    if !maximized {
                        let outer = vp.outer_rect;
                        self.last_window_rect = Some((
                            outer.map(|r| r.min.x * z),
                            outer.map(|r| r.min.y * z),
                            w,
                            h,
                            false,
                        ));
                    } else if let Some((x, y, pw, ph, _)) = self.last_window_rect {
                        self.last_window_rect = Some((x, y, pw, ph, true));
                    } else {
                        self.last_window_rect = Some((None, None, w, h, true));
                    }
                }
            });
        }

        for action in self.tray.drain_actions() {
            match action {
                TrayAction::Restore => self.restore_from_tray(),
                TrayAction::ToggleVisibility => {
                    if self.tray.is_window_hidden() || self.tray.is_main_window_minimized() {
                        self.restore_from_tray();
                    } else {
                        let _ = self.hide_to_tray(true);
                    }
                }
                TrayAction::OpenTricorder => {
                    self.restore_from_tray();
                    self.active_view = NavView::Tricorder;
                }
                TrayAction::OpenOptions => {
                    self.restore_from_tray();
                    self.tricorder_state.open_options_modal();
                }
                TrayAction::Quit => {
                    self.force_quit = true;
                    self.save_window_placement();
                    let _ = self.tray.set_icon_visible(false);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        if self.tricorder_state.config.minimize_to_tray
            && !self.tray.is_window_hidden()
            && self.tray.is_available()
            && self.tray.is_main_window_minimized()
        {
            self.pre_tray_maximized = self.last_window_rect.is_some_and(|(_, _, _, _, m)| m);
            let _ = self.hide_to_tray(false);
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            let can_hide = self.tricorder_state.config.close_to_tray
                && !self.force_quit
                && !crate::tricorder::tray::is_session_ending()
                && !self.tray.is_window_hidden()
                && self.tray.is_available()
                && self.capture_tour.is_none();
            if can_hide && self.hide_to_tray(true) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else {
                if self.capture_tour.is_none() {
                    self.save_window_placement();
                }
                let _ = self.tray.set_icon_visible(false);
            }
        }

        let want_dark = if self.active_view == NavView::Tricorder {
            match self.tricorder_state.config.theme_mode() {
                TricorderThemeMode::Dark => true,
                TricorderThemeMode::Light => false,
                TricorderThemeMode::Auto => !self.palette.is_light,
            }
        } else {
            !self.palette.is_light
        };
        if self.frame_counter >= 2 && self.last_titlebar_dark != Some(want_dark) {
            sync_native_titlebar_theme(want_dark);
            self.last_titlebar_dark = Some(want_dark);
        }
    }

    fn set_theme(&mut self, ctx: &egui::Context, kind: ThemeKind) {
        self.config.theme = kind;
        self.palette = ThemePalette::from_kind(kind);
        apply_palette(ctx, &self.palette);
        self.last_applied_theme = Some(kind);
        let _ = self.config.save();
    }

    fn open_settings_modal(&mut self) {
        self.open_settings_on_tab(SettingsTab::General, false);
    }

    fn open_settings_about(&mut self, auto_check: bool) {
        self.open_settings_on_tab(SettingsTab::About, auto_check);
    }

    fn open_settings_on_tab(&mut self, tab: SettingsTab, auto_check: bool) {
        let os_kind = crate::tricorder::autostart::detect_os_autostart_kind();
        let tc = &self.tricorder_state.config;
        self.settings_autostart = SettingsAutostartDraft {
            enabled: os_kind.is_enabled(),
            elevated: if os_kind.is_enabled() {
                os_kind.is_elevated()
            } else {
                tc.autostart_elevated
            },
            mode: tc.autostart_mode,
            open_tricorder: tc.autostart_open_tricorder,
            delay_secs: tc.autostart_delay_secs,
            os_kind,
            error_text: None,
        };
        self.settings_tab = tab;
        self.show_settings = true;
        if tab == SettingsTab::About
            && auto_check
            && self.capture_tour.is_none()
            && !self.updater.is_busy()
            && !self.updater.is_ready_to_relaunch()
        {
            self.updater.start_check();
        }
    }

    fn draw_settings_modal(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        if self.updater.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        let p = self.palette;
        let mut open = self.show_settings;
        let mut close_clicked = false;
        let mut save_clicked = false;
        let mut tc_graph_dirty = false;
        let mut new_theme = self.config.theme;
        let mut relaunch_target: Option<std::path::PathBuf> = None;
        let prev_tab = self.settings_tab;
        let upd_avail = self.updater.has_available_update();
        let upd_ready = self.updater.is_ready_to_relaunch();

        let autostart_dirty = {
            let want_elev = cfg!(windows) && self.settings_autostart.elevated;
            let tc = &self.tricorder_state.config;
            self.settings_autostart.enabled != self.settings_autostart.os_kind.is_enabled()
                || (self.settings_autostart.enabled
                    && (want_elev != self.settings_autostart.os_kind.is_elevated()
                        || self.settings_autostart.mode != tc.autostart_mode
                        || self.settings_autostart.open_tricorder != tc.autostart_open_tricorder
                        || self.settings_autostart.delay_secs != tc.autostart_delay_secs))
        };

        egui::Window::new("Settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(530.0)
            .min_width(530.0)
            .show(ctx, |ui| {
                // Top section switcher: General | About & Updates (Chrome-style)
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.settings_tab, SettingsTab::General, "General");
                    let about_lbl = if upd_ready {
                        "About & Updates · Restart"
                    } else if upd_avail {
                        "About & Updates · New"
                    } else {
                        "About & Updates"
                    };
                    ui.selectable_value(&mut self.settings_tab, SettingsTab::About, about_lbl);
                });
                ui.separator();

                if self.settings_tab == SettingsTab::About {
                    self.draw_settings_about_tab(ctx, ui, &p, &mut relaunch_target);
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Close").clicked() {
                            close_clicked = true;
                        }
                        if autostart_dirty {
                            ui.add_space(8.0);
                            crate::ui::charts::badge_pill(ui, "UNSAVED AUTOSTART", p.amber);
                            if ui.small_button("< Back to Save & Apply").clicked() {
                                self.settings_tab = SettingsTab::General;
                            }
                        }
                    });
                    return;
                }

                egui::ScrollArea::vertical()
                    .max_height(575.0)
                    .show(ui, |ui| {
                        // Quick Chrome-style Update shortcut bar right in General Settings
                        p.card_frame_compact().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "RustyTrace v{}",
                                        env!("CARGO_PKG_VERSION")
                                    ))
                                    .strong()
                                    .size(11.5),
                                );
                                if upd_ready {
                                    crate::ui::charts::badge_pill(ui, "RESTART TO UPDATE", p.green);
                                } else if upd_avail {
                                    crate::ui::charts::badge_pill(ui, "UPDATE AVAILABLE", p.cyan);
                                } else if self.updater.is_busy() {
                                    ui.spinner();
                                    ui.label(
                                        egui::RichText::new("Checking…")
                                            .size(10.2)
                                            .color(p.text_muted),
                                    );
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let btn_txt = if upd_ready {
                                            "Relaunch…"
                                        } else if upd_avail {
                                            "View Update…"
                                        } else {
                                            "Check for Updates…"
                                        };
                                        if ui
                                            .small_button(btn_txt)
                                            .on_hover_text(
                                                "Open About RustyTrace to check, verify (SHA-256), and install updates",
                                            )
                                            .clicked()
                                        {
                                            self.settings_tab = SettingsTab::About;
                                            if self.capture_tour.is_none()
                                                && !self.updater.is_busy()
                                                && !upd_ready
                                            {
                                                self.updater.start_check();
                                            }
                                        }
                                    },
                                );
                            });
                        });
                        ui.add_space(6.0);

                        egui::Grid::new("settings_grid")
                            .num_columns(2)
                            .spacing([18.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Visual Theme");
                                egui::ComboBox::from_id_salt("settings_theme_cb")
                                    .selected_text(new_theme.label())
                                    .show_ui(ui, |ui| {
                                        for &t in ThemeKind::ALL {
                                            ui.selectable_value(&mut new_theme, t, t.label());
                                        }
                                    });
                                ui.end_row();

                                ui.label("Telemetry Interval (ms)");
                                ui.add(
                                    egui::Slider::new(
                                        &mut self.config.refresh_interval_ms,
                                        250..=5000,
                                    )
                                    .suffix(" ms"),
                                );
                                ui.end_row();

                                ui.label("Animation Rate (Hz)");
                                ui.add(
                                    egui::Slider::new(&mut self.config.target_fps, 10..=60)
                                        .suffix(" Hz"),
                                );
                                ui.end_row();

                                ui.label("UI Zoom Scale");
                                ui.add(
                                    egui::Slider::new(&mut self.config.ui_scale, 0.7..=2.0)
                                        .step_by(0.05)
                                        .suffix("×"),
                                );
                                ui.end_row();

                                ui.label("Flight Recorder Window");
                                ui.add(
                                    egui::Slider::new(
                                        &mut self.config.flight_recorder_seconds,
                                        120..=3600,
                                    )
                                    .suffix(" s"),
                                );
                                ui.end_row();

                                ui.label("CPU Spike Marker (%)");
                                ui.add(
                                    egui::Slider::new(
                                        &mut self.config.cpu_spike_threshold,
                                        30.0..=98.0,
                                    )
                                    .suffix("%"),
                                );
                                ui.end_row();

                                ui.label("GPU Spike Marker (%)");
                                ui.add(
                                    egui::Slider::new(
                                        &mut self.config.gpu_spike_threshold,
                                        30.0..=98.0,
                                    )
                                    .suffix("%"),
                                );
                                ui.end_row();

                                ui.label("Flight Recorder GPUs");
                                ui.horizontal(|ui| {
                                    for &gm in crate::types::FlightGpuDisplayMode::ALL {
                                        ui.selectable_value(
                                            &mut self.config.flight_gpu_display_mode,
                                            gm,
                                            gm.label(),
                                        )
                                        .on_hover_text(gm.description());
                                    }
                                });
                                ui.end_row();
                            });

                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut self.config.flight_archive_enabled,
                            "Archive Flight Recorder sessions & spike events in Documents",
                        )
                        .on_hover_text(
                            "Opt-in local archive saved to your OS Documents folder (RustyTrace/FlightRecorderArchive) for later debugging.",
                        );
                        ui.indent("settings_flight_archive_indent", |ui| {
                            ui.horizontal(|ui| {
                                ui.label("Retention:");
                                ui.add(
                                    egui::DragValue::new(&mut self.config.flight_archive_max_days)
                                        .range(1..=365)
                                        .suffix(" days"),
                                );
                                ui.label("Max size:");
                                ui.add(
                                    egui::DragValue::new(&mut self.config.flight_archive_max_mb)
                                        .range(20..=4096)
                                        .speed(10.0)
                                        .suffix(" MB"),
                                );
                                let arch_dir =
                                    crate::telemetry::flight_recorder::default_archive_dir();
                                if ui.small_button("Open Folder").clicked() {
                                    let _ = crate::platform::open_folder_in_file_manager(&arch_dir);
                                }
                            });
                            ui.label(
                                egui::RichText::new(format!(
                                    "Path: {}",
                                    crate::telemetry::flight_recorder::default_archive_dir()
                                        .display()
                                ))
                                .font(mono(9.0))
                                .color(p.text_dim),
                            );
                        });

                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut self.config.kill_existing_on_block,
                            "Kill existing TCP sockets when adding a Block rule",
                        );
                        ui.checkbox(
                            &mut self.config.reverse_dns_enabled,
                            "Background reverse DNS (PTR) lookups for remote IPs",
                        );
                        ui.checkbox(
                            &mut self.config.mini_mode_always_on_top,
                            "Keep Mini-Mode floating widget always on top",
                        );
                        if ui
                            .checkbox(
                                &mut self.config.always_on_top,
                                "Keep main window always on top",
                            )
                            .changed()
                        {
                            let _ = self.config.save();
                        }
                        if ui
                            .checkbox(
                                &mut self.tricorder_state.config.minimize_to_tray,
                                "Minimize to system tray",
                            )
                            .changed()
                        {
                            tc_graph_dirty = true;
                            self.sync_tray_visibility();
                        }
                        if ui
                            .checkbox(
                                &mut self.tricorder_state.config.close_to_tray,
                                "Close (×) minimizes to system tray",
                            )
                            .changed()
                        {
                            tc_graph_dirty = true;
                            self.sync_tray_visibility();
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Login Autostart & Privileges")
                                    .strong()
                                    .size(12.0),
                            );
                            let status_col = match self.settings_autostart.os_kind {
                                crate::tricorder::autostart::AutostartKind::ElevatedTask => p.green,
                                crate::tricorder::autostart::AutostartKind::Standard => p.cyan,
                                crate::tricorder::autostart::AutostartKind::None => p.text_dim,
                            };
                            crate::ui::charts::badge_pill(
                                ui,
                                self.settings_autostart.os_kind.badge_label(),
                                status_col,
                            );
                            if autostart_dirty {
                                crate::ui::charts::badge_pill(
                                    ui,
                                    "UNSAVED — click Save & Apply",
                                    p.amber,
                                );
                            }
                        });
                        ui.add_space(2.0);
                        ui.checkbox(
                            &mut self.settings_autostart.enabled,
                            format!(
                                "Start automatically with {}",
                                crate::tricorder::autostart::autostart_platform_label()
                            ),
                        );
                        ui.add_enabled_ui(self.settings_autostart.enabled, |ui| {
                            ui.indent("settings_autostart_indent", |ui| {
                                ui.horizontal(|ui| {
                                    ui.label("Start mode:");
                                    egui::ComboBox::from_id_salt("settings_autostart_mode_cb")
                                        .selected_text(self.settings_autostart.mode.label())
                                        .width(195.0)
                                        .show_ui(ui, |ui| {
                                            for &m in crate::tricorder::config::AutostartMode::ALL {
                                                ui.selectable_value(
                                                    &mut self.settings_autostart.mode,
                                                    m,
                                                    m.label(),
                                                );
                                            }
                                        });
                                    ui.add_space(6.0);
                                    ui.label("Delay:");
                                    ui.add(
                                        egui::DragValue::new(
                                            &mut self.settings_autostart.delay_secs,
                                        )
                                        .range(
                                            0..=crate::tricorder::autostart::MAX_AUTOSTART_DELAY_SECS,
                                        )
                                        .speed(0.5)
                                        .suffix(" s"),
                                    );
                                });
                                ui.checkbox(
                                    &mut self.settings_autostart.open_tricorder,
                                    "Open directly in System Tricorder (--view tricorder)",
                                );
                                #[cfg(windows)]
                                {
                                    ui.checkbox(
                                        &mut self.settings_autostart.elevated,
                                        "Start as Administrator without UAC prompt at login",
                                    )
                                    .on_hover_text(
                                        "Uses the official Windows Task Scheduler (\\RustyTrace, RunLevel = HighestAvailable). Requires one-time UAC confirmation when saving.",
                                    );
                                }
                            });
                        });
                        let tray_on = self.tricorder_state.config.minimize_to_tray
                            || self.tricorder_state.config.close_to_tray;
                        let auto_hint = if !self.settings_autostart.enabled {
                            "Disabled. RustyTrace will only start when launched manually."
                        } else if cfg!(windows) && self.settings_autostart.elevated {
                            if tray_on {
                                "Starts elevated via Windows Task Scheduler (\\RustyTrace) with no UAC prompt at login and stays elevated in the system tray."
                            } else {
                                "Starts elevated via Windows Task Scheduler (\\RustyTrace) with no UAC prompt at login. Tip: enable System Tray above to reopen it anytime without UAC."
                            }
                        } else {
                            "Registers a standard per-user login entry (no admin rights required)."
                        };
                        ui.label(
                            egui::RichText::new(auto_hint)
                                .size(10.0)
                                .color(p.text_muted),
                        );
                        #[cfg(windows)]
                        if self.settings_autostart.enabled && self.settings_autostart.elevated {
                            let in_protected = std::env::current_exe()
                                .map(|ep| {
                                    crate::tricorder::autostart::is_path_in_protected_windows_dir(
                                        &ep,
                                    )
                                })
                                .unwrap_or(false);
                            if !in_protected {
                                ui.label(
                                    egui::RichText::new(
                                        "Security tip: For elevated autostart, keep RustyTrace.exe in an admin-protected folder (e.g. C:\\Program Files\\RustyTrace).",
                                    )
                                    .size(9.8)
                                    .color(p.amber),
                                );
                            }
                        }
                        if let Some(ref err) = self.settings_autostart.error_text {
                            ui.add_space(3.0);
                            ui.label(egui::RichText::new(err).size(10.2).color(p.red));
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Graph Style (per view)")
                                    .strong()
                                    .size(12.0)
                                    .color(p.accent),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button("↺ Reset Defaults")
                                        .on_hover_text(
                                            "Reset monitor views to Oscilloscope and Tricorder to Tricorder Classic (3s)",
                                        )
                                        .clicked()
                                    {
                                        self.config.dashboard_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.performance_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.flight_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.traffic_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.processes_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.mini_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.sidebar_graph_style =
                                            GraphStyle::TmogOscilloscope;
                                        self.config.time_axis_mode = TimeAxisMode::Logarithmic;
                                        self.tricorder_state.config.graph_style =
                                            GraphStyle::TricorderClassic;
                                        self.tricorder_state.config.time_window =
                                            TricorderTimeWindow::Live3s;
                                        tc_graph_dirty = true;
                                    }
                                    ui.menu_button("Apply to All", |ui| {
                                        ui.set_min_width(195.0);
                                        for &st in GraphStyle::ALL {
                                            if ui
                                                .button(st.label())
                                                .on_hover_text(st.description())
                                                .clicked()
                                            {
                                                self.config.dashboard_graph_style = st;
                                                self.config.performance_graph_style = st;
                                                self.config.flight_graph_style = st;
                                                self.config.traffic_graph_style = st;
                                                self.config.processes_graph_style = st;
                                                self.config.mini_graph_style = st;
                                                self.config.sidebar_graph_style = st;
                                                self.tricorder_state.config.graph_style = st;
                                                tc_graph_dirty = true;
                                                ui.close_menu();
                                            }
                                        }
                                    });
                                },
                            );
                        });
                        ui.add_space(4.0);
                        egui::Grid::new("settings_graphs_grid")
                            .num_columns(2)
                            .spacing([18.0, 5.0])
                            .show(ui, |ui| {
                                ui.label("Time Axis (default: Log)");
                                time_axis_toggle(ui, &mut self.config.time_axis_mode);
                                ui.end_row();

                                ui.label("System Tricorder (default: Classic)");
                                ui.horizontal(|ui| {
                                    if graph_style_picker(
                                        ui,
                                        "set_gs_tricorder",
                                        &mut self.tricorder_state.config.graph_style,
                                        GraphStyle::TricorderClassic,
                                        124.0,
                                    ) {
                                        tc_graph_dirty = true;
                                    }
                                    let prev_w = self.tricorder_state.config.time_window;
                                    egui::ComboBox::from_id_salt("set_tw_tricorder")
                                        .selected_text(prev_w.short_label())
                                        .width(54.0)
                                        .show_ui(ui, |ui| {
                                            for &w in TricorderTimeWindow::ALL {
                                                ui.selectable_value(
                                                    &mut self.tricorder_state.config.time_window,
                                                    w,
                                                    w.label(),
                                                );
                                            }
                                        });
                                    if self.tricorder_state.config.time_window != prev_w {
                                        tc_graph_dirty = true;
                                    }
                                });
                                ui.end_row();

                                ui.label("Dashboard");
                                graph_style_picker(
                                    ui,
                                    "set_gs_dashboard",
                                    &mut self.config.dashboard_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Performance");
                                graph_style_picker(
                                    ui,
                                    "set_gs_perf",
                                    &mut self.config.performance_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Flight Recorder Timeline");
                                graph_style_picker(
                                    ui,
                                    "set_gs_flight",
                                    &mut self.config.flight_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Traffic Graph (Bandwidth Charts)");
                                graph_style_picker(
                                    ui,
                                    "set_gs_traffic",
                                    &mut self.config.traffic_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Processes (Inspector Sparklines)");
                                graph_style_picker(
                                    ui,
                                    "set_gs_proc",
                                    &mut self.config.processes_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Mini-Mode Widget");
                                graph_style_picker(
                                    ui,
                                    "set_gs_mini",
                                    &mut self.config.mini_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();

                                ui.label("Sidebar CPU Sparkline");
                                graph_style_picker(
                                    ui,
                                    "set_gs_sidebar",
                                    &mut self.config.sidebar_graph_style,
                                    GraphStyle::TmogOscilloscope,
                                    184.0,
                                );
                                ui.end_row();
                            });

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("Debug & Diagnostics")
                                .strong()
                                .size(12.0)
                                .color(p.text),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Rotating file logs & crash reports (with backtrace) are always written automatically.",
                            )
                            .size(10.0)
                            .color(p.text_muted),
                        );
                        ui.add_space(4.0);
                        let diag_info = crate::diagnostics::runtime_info();
                        egui::Grid::new("settings_diag_grid")
                            .num_columns(2)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Log Level (live)");
                                let prev_lvl = crate::diagnostics::normalize_log_level(
                                    &self.config.log_level,
                                );
                                let mut picked_lvl = prev_lvl.to_string();
                                egui::ComboBox::from_id_salt("settings_log_level_cb")
                                    .selected_text(picked_lvl.to_ascii_uppercase())
                                    .width(120.0)
                                    .show_ui(ui, |ui| {
                                        for lvl in crate::diagnostics::LOG_LEVELS {
                                            ui.selectable_value(
                                                &mut picked_lvl,
                                                lvl.to_string(),
                                                lvl.to_ascii_uppercase(),
                                            );
                                        }
                                    });
                                if picked_lvl != prev_lvl {
                                    self.config.log_level =
                                        crate::diagnostics::set_log_level(&picked_lvl).to_string();
                                    let _ = self.config.save();
                                }
                                ui.end_row();

                                ui.label("Active Renderer");
                                ui.label(
                                    egui::RichText::new(&diag_info.active_renderer)
                                        .font(mono(9.8))
                                        .color(p.text),
                                );
                                ui.end_row();

                                #[cfg(windows)]
                                {
                                    ui.label("OBS Capture Tip");
                                    ui.label(
                                        egui::RichText::new(
                                            "Window Capture > Windows 10 (1903+) [WGC], not Automatic/BitBlt.\nRun OBS as Admin when RustyTrace is elevated.",
                                        )
                                        .size(9.6)
                                        .color(p.text_muted),
                                    );
                                    ui.end_row();
                                }

                                ui.label("Process / Privileges");
                                ui.label(
                                    egui::RichText::new(format!(
                                        "PID {}  ·  {}{}",
                                        diag_info.pid,
                                        if diag_info.elevated {
                                            "Administrator"
                                        } else {
                                            "Standard user"
                                        },
                                        if diag_info.debug_mode {
                                            "  ·  --debug"
                                        } else {
                                            ""
                                        }
                                    ))
                                    .font(mono(9.8))
                                    .color(p.text_muted),
                                );
                                ui.end_row();
                            });
                        if let Some(ref fb) = diag_info.renderer_fallback_note {
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(format!("Renderer fallback: {fb}"))
                                    .font(mono(9.3))
                                    .color(p.amber),
                            );
                        }
                        if let Some(ref crash) = diag_info.last_crash_file {
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Last crash report: {}",
                                    crash.display()
                                ))
                                .font(mono(9.3))
                                .color(p.amber),
                            );
                        }
                        ui.add_space(5.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Debug Console (F12)").clicked() {
                                self.show_debug_console = true;
                            }
                            if ui.button("Open Logs Folder").clicked() {
                                match crate::diagnostics::open_logs_folder() {
                                    Ok(()) => {
                                        self.local_toast = Some((
                                            Instant::now(),
                                            true,
                                            "Opened logs folder".to_string(),
                                        ));
                                    }
                                    Err(e) => {
                                        self.local_toast = Some((
                                            Instant::now(),
                                            false,
                                            format!("Could not open logs folder: {e}"),
                                        ));
                                    }
                                }
                            }
                            if ui.button("Copy Diagnostics").clicked() {
                                ctx.copy_text(crate::diagnostics::build_diagnostic_report(100));
                                self.local_toast = Some((
                                    Instant::now(),
                                    true,
                                    "Diagnostics report copied to clipboard".to_string(),
                                ));
                            }
                        });

                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Config: {}\nRules:  {}\nLog:    {}",
                                AppConfig::config_path().display(),
                                crate::core::rule_store::rules_path().display(),
                                diag_info.log_file.display()
                            ))
                            .font(mono(9.5))
                            .color(p.text_dim),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Shortcuts: Ctrl+1..9 switch views · Ctrl+T Tricorder · Ctrl+N new rule · Ctrl+M mini-mode · F12 debug log · Ctrl+/- zoom",
                            )
                            .size(10.0)
                            .color(p.text_muted),
                        );
                    });

                ui.separator();
                ui.horizontal(|ui| {
                    let save_btn = if autostart_dirty {
                        egui::Button::new(
                            egui::RichText::new("Save & Apply *")
                                .strong()
                                .color(crate::ui::theme::best_text_on(p.accent)),
                        )
                        .fill(p.accent)
                    } else {
                        egui::Button::new("Save & Apply")
                    };
                    if ui.add(save_btn).clicked() {
                        save_clicked = true;
                    }
                    if autostart_dirty {
                        ui.label(
                            egui::RichText::new("Pending Login Autostart change — apply to update OS.")
                                .size(10.0)
                                .color(p.amber),
                        );
                    }
                });
            });

        if close_clicked {
            open = false;
        }
        if new_theme != self.config.theme {
            self.set_theme(ctx, new_theme);
        }
        if tc_graph_dirty {
            let _ = self.tricorder_state.config.save_default();
            let _ = self.config.save();
        }
        if save_clicked {
            let queue_cfg = crate::core::startup_queue::StartupQueueConfig::load_default();
            let run_queue_flag = queue_cfg.auto_run_on_login && !queue_cfg.items.is_empty();
            let want_elevated = cfg!(windows) && self.settings_autostart.elevated;
            let tc = &self.tricorder_state.config;
            let os_mismatch = self.settings_autostart.enabled
                != self.settings_autostart.os_kind.is_enabled()
                || (self.settings_autostart.enabled
                    && want_elevated != self.settings_autostart.os_kind.is_elevated());
            let need_auto_sync = os_mismatch
                || self.settings_autostart.enabled != tc.autostart
                || (self.settings_autostart.enabled
                    && (want_elevated != tc.autostart_elevated
                        || self.settings_autostart.mode != tc.autostart_mode
                        || self.settings_autostart.open_tricorder != tc.autostart_open_tricorder
                        || self.settings_autostart.delay_secs != tc.autostart_delay_secs));
            let auto_res = if need_auto_sync {
                crate::tricorder::autostart::set_os_autostart_full(
                    self.settings_autostart.enabled,
                    want_elevated,
                    self.settings_autostart.mode,
                    self.settings_autostart.open_tricorder,
                    self.settings_autostart.delay_secs,
                    run_queue_flag,
                )
            } else {
                Ok(())
            };
            match auto_res {
                Ok(()) => {
                    self.tricorder_state.config.autostart = self.settings_autostart.enabled;
                    self.tricorder_state.config.autostart_elevated =
                        self.settings_autostart.enabled && want_elevated;
                    self.tricorder_state.config.autostart_mode = self.settings_autostart.mode;
                    self.tricorder_state.config.autostart_open_tricorder =
                        self.settings_autostart.open_tricorder;
                    self.tricorder_state.config.autostart_delay_secs = self
                        .settings_autostart
                        .delay_secs
                        .min(crate::tricorder::autostart::MAX_AUTOSTART_DELAY_SECS);
                    self.settings_autostart.os_kind =
                        crate::tricorder::autostart::detect_os_autostart_kind();
                    self.settings_autostart.error_text = None;
                    self.sys_state.startup_os_autostart = Some(self.settings_autostart.os_kind);
                    let _ = self.tricorder_state.config.save_default();
                    let _ = self.config.save();
                    self.hub.send(HubCommand::UpdateConfig {
                        refresh_ms: self.config.refresh_interval_ms,
                        reverse_dns: self.config.reverse_dns_enabled,
                        flight_seconds: self.config.flight_recorder_seconds,
                        cpu_spike_threshold: self.config.cpu_spike_threshold,
                        gpu_spike_threshold: self.config.gpu_spike_threshold,
                        flight_archive_enabled: self.config.flight_archive_enabled,
                        flight_archive_max_days: self.config.flight_archive_max_days,
                        flight_archive_max_mb: self.config.flight_archive_max_mb,
                    });
                    let toast_msg = if need_auto_sync
                        && self.settings_autostart.enabled
                        && want_elevated
                    {
                        "Settings saved — elevated login autostart enabled (Task Scheduler)"
                    } else if need_auto_sync && self.settings_autostart.enabled {
                        "Settings saved — login autostart enabled"
                    } else if need_auto_sync {
                        "Settings saved — login autostart removed"
                    } else {
                        "Settings saved & applied"
                    };
                    self.local_toast = Some((Instant::now(), true, toast_msg.to_string()));
                    open = false;
                }
                Err(e) => {
                    self.settings_autostart.error_text =
                        Some(format!("Autostart error: {e}"));
                }
            }
        }
        // Chrome behavior: switching into About & Updates triggers an automatic check if idle.
        if prev_tab != SettingsTab::About
            && self.settings_tab == SettingsTab::About
            && self.capture_tour.is_none()
            && !self.updater.has_checked()
            && !self.updater.is_busy()
        {
            self.updater.start_check();
        }
        if let Some(target) = relaunch_target {
            match crate::tricorder::updater::relaunch_binary(&target) {
                Ok(()) => {
                    self.force_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(e) => {
                    self.local_toast = Some((Instant::now(), false, e));
                }
            }
        }
        self.show_settings = open;
    }

    fn draw_settings_about_tab(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        p: &ThemePalette,
        relaunch_target: &mut Option<std::path::PathBuf>,
    ) {
        use crate::tricorder::updater::{
            UpdateStatus, GITHUB_CHANGELOG_URL, GITHUB_ISSUES_URL, GITHUB_LICENSE_URL,
            GITHUB_RELEASES_PAGE_URL, GITHUB_REPO_URL,
        };
        let diag_info = crate::diagnostics::runtime_info();
        let status = self.updater.status();

        egui::ScrollArea::vertical()
            .max_height(530.0)
            .show(ui, |ui| {
                // Brand header (Chrome "About" style)
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::hover());
                    crate::app_icon::paint_logo(ui, logo_r);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("RustyTrace")
                                    .size(19.0)
                                    .strong()
                                    .color(p.text),
                            );
                            crate::ui::charts::badge_pill(
                                ui,
                                &format!("v{}", diag_info.version),
                                p.accent,
                            );
                            crate::ui::charts::badge_pill(
                                ui,
                                if diag_info.elevated { "ADMIN" } else { "USER" },
                                if diag_info.elevated { p.green } else { p.amber },
                            );
                        });
                        ui.label(
                            egui::RichText::new(format!(
                                "Network Monitor, Kernel Firewall & System Monitor · {} · MIT License",
                                diag_info.os_arch
                            ))
                            .size(10.5)
                            .color(p.text_muted),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "Renderer: {}",
                                diag_info.active_renderer
                            ))
                            .font(mono(9.5))
                            .color(p.text_dim),
                        );
                    });
                });

                ui.add_space(10.0);

                // Live Update Status & Installer Card
                p.card_frame_compact().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    match status {
                        UpdateStatus::Idle => {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Software Updates")
                                        .strong()
                                        .size(12.5)
                                        .color(p.text),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Check for updates").clicked() {
                                            self.updater.start_check();
                                        }
                                    },
                                );
                            });
                            ui.label(
                                egui::RichText::new(
                                    "Checks GitHub Releases (SHA-256 verified) and local Git remotes when running from source.",
                                )
                                .size(10.5)
                                .color(p.text_muted),
                            );
                        }
                        UpdateStatus::Checking { stage } => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new("Checking for updates…")
                                            .strong()
                                            .size(12.5)
                                            .color(p.text),
                                    );
                                    ui.label(
                                        egui::RichText::new(stage)
                                            .size(10.5)
                                            .color(p.text_muted),
                                    );
                                });
                            });
                        }
                        UpdateStatus::UpToDate {
                            current_version,
                            latest_tag,
                            release_url,
                            git_info,
                            checked_at,
                        } => {
                            ui.horizontal(|ui| {
                                crate::ui::charts::badge_pill(ui, "OK", p.green);
                                ui.label(
                                    egui::RichText::new("RustyTrace is up to date")
                                        .strong()
                                        .size(13.0)
                                        .color(p.text),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Check again").clicked() {
                                            self.updater.start_check();
                                        }
                                    },
                                );
                            });
                            ui.add_space(3.0);
                            let latest_note = latest_tag
                                .as_deref()
                                .map(|t| format!(" · Latest GitHub release: {t}"))
                                .unwrap_or_default();
                            ui.label(
                                egui::RichText::new(format!(
                                    "Installed: v{current_version}{latest_note} · Checked at {checked_at}"
                                ))
                                .font(mono(9.8))
                                .color(p.text_muted),
                            );
                            if let Some(gi) = git_info {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Git checkout ({}): {}",
                                        gi.branch, gi.note
                                    ))
                                    .font(mono(9.5))
                                    .color(p.text_dim),
                                );
                            }
                            ui.add_space(2.0);
                            ui.hyperlink_to("View latest release on GitHub ↗", release_url);
                        }
                        UpdateStatus::UpdateAvailable {
                            current_version,
                            release,
                            git_info,
                            release_newer,
                            git_behind,
                            checked_at,
                        } => {
                            let target_lbl = if release_newer {
                                release
                                    .as_ref()
                                    .map(|r| format!("v{current_version} -> {}", r.tag_name))
                                    .unwrap_or_else(|| format!("{git_behind} new commit(s)"))
                            } else {
                                format!("{git_behind} new Git commit(s)")
                            };
                            ui.horizontal(|ui| {
                                crate::ui::charts::badge_pill(ui, "UPDATE", p.cyan);
                                ui.label(
                                    egui::RichText::new(format!("Update available: {target_lbl}"))
                                        .strong()
                                        .size(13.0)
                                        .color(p.text),
                                );
                            });
                            ui.add_space(3.0);

                            if let Some(ref rel) = release {
                                if release_newer {
                                    let size_str = if rel.asset_size > 0 {
                                        format!(" · {}", format_bytes(rel.asset_size))
                                    } else {
                                        String::new()
                                    };
                                    let date_str = if !rel.published_at.is_empty() {
                                        format!(" · {}", rel.published_at)
                                    } else {
                                        String::new()
                                    };
                                    let asset_lbl = rel
                                        .asset_name
                                        .as_deref()
                                        .unwrap_or("Manual download");
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}{} · {}{} · SHA-256 verified",
                                            rel.name, date_str, asset_lbl, size_str
                                        ))
                                        .font(mono(9.6))
                                        .color(p.text_muted),
                                    );
                                    if !rel.body.is_empty() {
                                        ui.add_space(4.0);
                                        egui::CollapsingHeader::new("Release notes")
                                            .default_open(true)
                                            .show(ui, |ui| {
                                                egui::ScrollArea::vertical()
                                                    .id_salt("about_release_notes")
                                                    .max_height(110.0)
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            egui::RichText::new(&rel.body)
                                                                .size(10.2)
                                                                .color(p.text_muted),
                                                        );
                                                    });
                                            });
                                    }
                                }
                            }

                            if let Some(ref gi) = git_info {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Git checkout ({}): {}",
                                        gi.branch, gi.note
                                    ))
                                    .font(mono(9.5))
                                    .color(p.text_dim),
                                );
                            }

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                let in_git_checkout = git_info.is_some();
                                if let Some(ref rel) = release {
                                    if release_newer && rel.can_auto_install() && !in_git_checkout {
                                        let install_btn = egui::Button::new(
                                            egui::RichText::new(format!(
                                                "Download & Install {}",
                                                rel.tag_name
                                            ))
                                            .strong()
                                            .color(crate::ui::theme::best_text_on(p.accent)),
                                        )
                                        .fill(p.accent);
                                        if ui.add(install_btn).clicked() {
                                            self.updater.start_install_release(rel.clone());
                                        }
                                    }
                                }
                                if git_behind > 0 {
                                    let rebuild_btn = egui::Button::new(
                                        egui::RichText::new("Git Pull & Rebuild")
                                            .strong()
                                            .color(crate::ui::theme::best_text_on(p.accent)),
                                    )
                                    .fill(p.accent);
                                    if ui
                                        .add(rebuild_btn)
                                        .on_hover_text(
                                            "Runs git pull --ff-only --autostash and cargo build --release, then offers Relaunch",
                                        )
                                        .clicked()
                                    {
                                        self.updater.start_git_update(true);
                                    }
                                    if ui.button("Git Pull Only").clicked() {
                                        self.updater.start_git_update(false);
                                    }
                                } else if let Some(ref rel) = release {
                                    if release_newer && rel.can_auto_install() && in_git_checkout {
                                        if ui
                                            .button(format!("Install Binary {}", rel.tag_name))
                                            .on_hover_text(
                                                "Download SHA-256 verified release binary in place of the current executable",
                                            )
                                            .clicked()
                                        {
                                            self.updater.start_install_release(rel.clone());
                                        }
                                    }
                                }
                                if ui.button("Check again").clicked() {
                                    self.updater.start_check();
                                }
                                let page_url = release
                                    .as_ref()
                                    .map(|r| r.html_url.as_str())
                                    .unwrap_or(GITHUB_RELEASES_PAGE_URL);
                                ui.hyperlink_to("Release page ↗", page_url);
                            });
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Checked at {checked_at} · Config, firewall rules, and Tricorder layout are preserved."
                                ))
                                .size(9.5)
                                .color(p.text_dim),
                            );
                        }
                        UpdateStatus::Installing {
                            stage,
                            progress,
                            detail,
                        } => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    egui::RichText::new("Updating RustyTrace…")
                                        .strong()
                                        .size(12.5)
                                        .color(p.text),
                                );
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::ProgressBar::new(progress.clamp(0.0, 1.0))
                                    .text(format!("{}%", (progress.clamp(0.0, 1.0) * 100.0).round() as u32))
                                    .animate(true),
                            );
                            ui.add_space(3.0);
                            ui.label(egui::RichText::new(stage).size(10.8).color(p.text));
                            if !detail.is_empty() {
                                ui.label(
                                    egui::RichText::new(detail)
                                        .font(mono(9.5))
                                        .color(p.text_dim),
                                );
                            }
                        }
                        UpdateStatus::ReadyToRelaunch {
                            target_exe,
                            new_version,
                            message,
                            ..
                        } => {
                            ui.horizontal(|ui| {
                                crate::ui::charts::badge_pill(ui, "READY", p.green);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Nearly up to date — relaunch for {new_version}"
                                    ))
                                    .strong()
                                    .size(13.0)
                                    .color(p.text),
                                );
                            });
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(message)
                                    .size(10.5)
                                    .color(p.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                let relaunch_btn = egui::Button::new(
                                    egui::RichText::new("Relaunch RustyTrace")
                                        .strong()
                                        .color(crate::ui::theme::best_text_on(p.green)),
                                )
                                .fill(p.green);
                                if ui.add(relaunch_btn).clicked() {
                                    *relaunch_target = Some(target_exe.clone());
                                }
                            });
                        }
                        UpdateStatus::Error {
                            message,
                            release_url,
                            checked_at,
                        } => {
                            ui.horizontal(|ui| {
                                crate::ui::charts::badge_pill(ui, "ERROR", p.red);
                                ui.label(
                                    egui::RichText::new("Update check failed")
                                        .strong()
                                        .size(12.5)
                                        .color(p.text),
                                );
                            });
                            ui.add_space(3.0);
                            ui.label(egui::RichText::new(message).size(10.3).color(p.red));
                            ui.add_space(5.0);
                            ui.horizontal(|ui| {
                                if ui.button("Try again").clicked() {
                                    self.updater.start_check();
                                }
                                ui.hyperlink_to("Open GitHub Releases ↗", release_url);
                            });
                            ui.label(
                                egui::RichText::new(format!("Attempted at {checked_at}"))
                                    .size(9.5)
                                    .color(p.text_dim),
                            );
                        }
                    }
                });

                ui.add_space(10.0);

                // Project links & Diagnostics
                p.card_frame_compact().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Project & Support")
                            .strong()
                            .size(11.5)
                            .color(p.text),
                    );
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.hyperlink_to("GitHub ↗", GITHUB_REPO_URL);
                        ui.label(egui::RichText::new("·").color(p.text_dim));
                        ui.hyperlink_to("Releases ↗", GITHUB_RELEASES_PAGE_URL);
                        ui.label(egui::RichText::new("·").color(p.text_dim));
                        ui.hyperlink_to("Changelog ↗", GITHUB_CHANGELOG_URL);
                        ui.label(egui::RichText::new("·").color(p.text_dim));
                        ui.hyperlink_to("Report Issue ↗", GITHUB_ISSUES_URL);
                        ui.label(egui::RichText::new("·").color(p.text_dim));
                        ui.hyperlink_to("MIT License ↗", GITHUB_LICENSE_URL);
                    });
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Binary: {}\nConfig: {}\nLog:    {}",
                            diag_info.exe_path,
                            AppConfig::config_path().display(),
                            diag_info.log_file.display()
                        ))
                        .font(mono(9.2))
                        .color(p.text_dim),
                    );
                    ui.add_space(5.0);
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy Diagnostics").clicked() {
                            ctx.copy_text(crate::diagnostics::build_diagnostic_report(100));
                            self.local_toast = Some((
                                Instant::now(),
                                true,
                                "Diagnostics report copied to clipboard".to_string(),
                            ));
                        }
                        if ui.small_button("Open Debug Console [F12]").clicked() {
                            self.show_debug_console = true;
                        }
                    });
                });

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Copyright © 2026 DaWasteh · Licensed under the MIT License.\nIncludes integrated System Tricorder port; features inspired by Dave Plummer's TMOG and freak288's NetWatch-Map / PyGuardDNS.",
                    )
                    .size(9.8)
                    .color(p.text_dim),
                );
            });
    }

    fn draw_debug_console_modal(&mut self, ctx: &egui::Context) {
        if !self.show_debug_console {
            return;
        }
        let p = self.palette;
        let mut open = self.show_debug_console;
        let info = crate::diagnostics::runtime_info();
        let all_logs = crate::diagnostics::snapshot_logs();
        let mut err_cnt = 0usize;
        let mut warn_cnt = 0usize;
        for entry in &all_logs {
            match entry.level {
                crate::diagnostics::LogLevel::Error => err_cnt += 1,
                crate::diagnostics::LogLevel::Warn => warn_cnt += 1,
                _ => {}
            }
        }

        egui::Window::new("Debug & Diagnostics — Live Log (F12)")
            .open(&mut open)
            .resizable(true)
            .collapsible(true)
            .default_pos([310.0, 140.0])
            .default_size([800.0, 460.0])
            .min_size([540.0, 300.0])
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(p.card_alt)
                    .stroke(egui::Stroke::new(1.0_f32, p.border))
                    .rounding(egui::Rounding::same(5.0))
                    .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            ui.label(
                                egui::RichText::new(format!("v{}", info.version))
                                    .font(mono(9.5))
                                    .strong()
                                    .color(p.accent),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "PID {} ({})",
                                    info.pid,
                                    if info.elevated { "Admin" } else { "Standard" }
                                ))
                                .font(mono(9.5))
                                .color(p.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(&info.active_renderer)
                                    .font(mono(9.5))
                                    .color(p.text),
                            );
                            ui.label(
                                egui::RichText::new(format!("Frame #{}", self.frame_counter))
                                    .font(mono(9.5))
                                    .color(p.text_dim),
                            );
                        });
                    });

                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.label(egui::RichText::new("Level:").size(11.0).color(p.text_muted));
                    let prev_lvl = crate::diagnostics::normalize_log_level(&info.log_level);
                    let mut picked_lvl = prev_lvl.to_string();
                    egui::ComboBox::from_id_salt("debug_win_log_level_cb")
                        .selected_text(picked_lvl.to_ascii_uppercase())
                        .width(74.0)
                        .show_ui(ui, |ui| {
                            for lvl in crate::diagnostics::LOG_LEVELS {
                                ui.selectable_value(
                                    &mut picked_lvl,
                                    lvl.to_string(),
                                    lvl.to_ascii_uppercase(),
                                );
                            }
                        });
                    if picked_lvl != prev_lvl {
                        self.config.log_level =
                            crate::diagnostics::set_log_level(&picked_lvl).to_string();
                        let _ = self.config.save();
                    }

                    ui.separator();
                    let err_lbl = if err_cnt > 0 {
                        format!("ERR ({err_cnt})")
                    } else {
                        "ERR".to_string()
                    };
                    let warn_lbl = if warn_cnt > 0 {
                        format!("WARN ({warn_cnt})")
                    } else {
                        "WARN".to_string()
                    };
                    ui.selectable_value(&mut self.debug_filter_level, None, "All");
                    ui.selectable_value(
                        &mut self.debug_filter_level,
                        Some(crate::diagnostics::LogLevel::Error),
                        err_lbl,
                    );
                    ui.selectable_value(
                        &mut self.debug_filter_level,
                        Some(crate::diagnostics::LogLevel::Warn),
                        warn_lbl,
                    );
                    ui.selectable_value(
                        &mut self.debug_filter_level,
                        Some(crate::diagnostics::LogLevel::Info),
                        "INFO",
                    );
                    ui.selectable_value(
                        &mut self.debug_filter_level,
                        Some(crate::diagnostics::LogLevel::Debug),
                        "DBG",
                    );

                    ui.separator();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.debug_search)
                            .hint_text("Filter log lines...")
                            .desired_width(136.0),
                    );
                    ui.checkbox(&mut self.debug_auto_scroll, "Auto-scroll");
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Open Logs Folder").clicked() {
                        match crate::diagnostics::open_logs_folder() {
                            Ok(()) => {
                                self.local_toast = Some((
                                    Instant::now(),
                                    true,
                                    "Opened logs folder".to_string(),
                                ));
                            }
                            Err(e) => {
                                self.local_toast = Some((
                                    Instant::now(),
                                    false,
                                    format!("Failed to open logs folder: {e}"),
                                ));
                            }
                        }
                    }
                    if ui.small_button("Copy Report").clicked() {
                        ctx.copy_text(crate::diagnostics::build_diagnostic_report(150));
                        self.local_toast = Some((
                            Instant::now(),
                            true,
                            "Diagnostics report copied to clipboard".to_string(),
                        ));
                    }
                    if ui.small_button("Clear View").clicked() {
                        crate::diagnostics::clear_memory_logs();
                    }
                    if ui
                        .small_button("Emit Test Log")
                        .on_hover_text("Write one sample INFO & DEBUG event to verify live logging")
                        .clicked()
                    {
                        tracing::info!("Manual diagnostics probe (frame={})", self.frame_counter);
                        tracing::debug!(
                            "Debug probe: view={:?}, renderer={}",
                            self.active_view,
                            info.active_renderer
                        );
                    }
                });

                ui.add_space(6.0);

                let needle = self.debug_search.trim().to_ascii_lowercase();
                let filtered: Vec<&crate::diagnostics::LogEntry> = all_logs
                    .iter()
                    .filter(|e| {
                        self.debug_filter_level.is_none_or(|lvl| e.level == lvl)
                            && (needle.is_empty()
                                || e.line.to_ascii_lowercase().contains(&needle))
                    })
                    .collect();

                // Reserve vertical space for Frame inner margins (12px) + footer line + spacing
                // so the bottom status line is never clipped at any window size.
                let scroll_h = (ui.available_height() - 40.0).max(120.0);
                egui::Frame::none()
                    .fill(p.bg)
                    .stroke(egui::Stroke::new(1.0_f32, p.border))
                    .rounding(egui::Rounding::same(4.0))
                    .inner_margin(egui::Margin::same(6.0))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        egui::ScrollArea::vertical()
                            .id_salt("debug_console_scroll")
                            .min_scrolled_height(scroll_h)
                            .max_height(scroll_h)
                            .auto_shrink([false, true])
                            .stick_to_bottom(self.debug_auto_scroll)
                            .show(ui, |ui| {
                                if filtered.is_empty() {
                                    ui.label(
                                        egui::RichText::new("No matching log lines.")
                                            .font(mono(9.8))
                                            .color(p.text_dim),
                                    );
                                } else {
                                    for entry in &filtered {
                                        let col = match entry.level {
                                            crate::diagnostics::LogLevel::Error => p.red,
                                            crate::diagnostics::LogLevel::Warn => p.amber,
                                            crate::diagnostics::LogLevel::Info => p.text,
                                            crate::diagnostics::LogLevel::Debug => p.text_muted,
                                            crate::diagnostics::LogLevel::Trace => p.text_dim,
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&entry.line)
                                                    .font(mono(9.3))
                                                    .color(col),
                                            )
                                            .wrap(),
                                        );
                                    }
                                }
                            });
                    });

                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!(
                            "{}/{} lines  ·  File: {}",
                            filtered.len(),
                            all_logs.len(),
                            info.log_file.display()
                        ))
                        .font(mono(9.0))
                        .color(p.text_dim),
                    )
                    .truncate(),
                )
                .on_hover_text(info.log_file.display().to_string());
            });

        self.show_debug_console = open;
    }
}

impl eframe::App for RustyTraceApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        // Match the active theme background so startup/resize frames never flash or stay white.
        self.palette.bg.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.last_applied_theme != Some(self.config.theme) {
            self.set_theme(ctx, self.config.theme);
        }
        if !self.config.ui_scale.is_finite() {
            self.config.ui_scale = 1.0;
        }
        ctx.set_zoom_factor(self.config.ui_scale.clamp(0.7, 2.2));
        self.frame_counter += 1;
        // Force immediate buffer swaps on the first several frames after startup / UAC desktop return.
        if self.frame_counter <= 6 {
            ctx.request_repaint();
        }
        self.handle_tray_and_lifecycle(ctx);
        self.handle_shortcuts(ctx);

        let is_tricorder = self.active_view == NavView::Tricorder;
        if self.tray.is_window_hidden() && self.tray.is_main_window_visible() {
            // Never skip painting while the main window is actually visible on screen.
            self.tray.set_window_hidden_flag(false);
        }
        let hidden_in_tray = self.tray.is_window_hidden() && !self.tray.is_main_window_visible();
        self.tricorder_state
            .set_active_and_paused(is_tricorder && !self.mini_mode, hidden_in_tray);

        if hidden_in_tray {
            ctx.request_repaint_after(Duration::from_millis(180));
            return;
        }

        // Sync main-window Always-on-Top state whenever not in Mini-Mode
        if !self.mini_mode && self.last_always_on_top != Some(self.config.always_on_top) {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                if self.config.always_on_top {
                    egui::WindowLevel::AlwaysOnTop
                } else {
                    egui::WindowLevel::Normal
                },
            ));
            self.last_always_on_top = Some(self.config.always_on_top);
        }

        let live_snap = self.hub.snapshot();
        let snap = if self.paused_ui {
            self.frozen_snap
                .get_or_insert_with(|| std::sync::Arc::clone(&live_snap))
                .clone()
        } else {
            self.frozen_snap = None;
            live_snap
        };
        let p = self.palette;

        // Crisp 30 FPS on System Tricorder; true up-to-60 Hz on TMOG & Traffic Graph views!
        if is_tricorder && !self.mini_mode {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else {
            let fps = self.config.target_fps.clamp(4, 60);
            ctx.request_repaint_after(Duration::from_millis((1000 / fps.max(1)) as u64));
        }

        // ── Floating Compact Mini-Mode ──────────────────────────────────────
        if self.mini_mode {
            let (exit_mini, style_changed) = crate::ui::mini_mode::render(
                ctx,
                &p,
                &snap,
                &mut self.config.mini_graph_style,
                self.config.time_axis_mode,
            );
            if style_changed {
                let _ = self.config.save();
            }
            if exit_mini {
                self.toggle_mini_mode(ctx);
            }
            self.step_capture_tour(ctx, snap.tick);
            return;
        }

        // ── Full-Window Tricorder Focus Mode (hide sidebar / bars) ──────────
        if is_tricorder && self.tricorder_state.focus_mode() {
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(p.bg).inner_margin(egui::Margin::ZERO))
                .show(ctx, |ui| {
                    let ev = self.tricorder_state.render(ctx, ui, &p);
                    if ev.tray_config_changed {
                        self.sync_tray_visibility();
                    }
                    if let Some((ok, msg)) = ev.toast {
                        self.local_toast = Some((Instant::now(), ok, msg));
                    }
                    if let Some(dark) = ev.titlebar_dark_override {
                        sync_native_titlebar_theme(dark);
                        self.last_titlebar_dark = Some(dark);
                    }
                    if let Some(next) = ev.navigate_to {
                        self.tricorder_state.set_focus_mode(false);
                        self.active_view = next;
                    }
                });
            self.step_capture_tour(ctx, snap.tick);
            return;
        }

        // ── Classic TMOG Performance Summary View (double-click graph / Esc) ─
        if self.active_view == NavView::Performance && self.perf_summary_mode {
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(p.bg).inner_margin(egui::Margin::same(8.0)))
                .show(ctx, |ui| {
                    let res = crate::ui::performance_view::render(
                        ui,
                        &p,
                        &snap,
                        &mut self.perf_state,
                        &mut self.config.performance_graph_style,
                        &mut self.config.time_axis_mode,
                        &mut self.config.show_kernel_times,
                        true,
                    );
                    if res.graph_style_changed {
                        let _ = self.config.save();
                    }
                    if res.toggle_summary_view {
                        self.perf_summary_mode = false;
                    }
                    if let Some(next) = res.navigate_to {
                        self.perf_summary_mode = false;
                        self.active_view = next;
                    }
                    if let Some(pid) = res.goto_process_pid {
                        self.perf_summary_mode = false;
                        if let Some(pr) = snap.processes.iter().find(|pr| pr.pid == pid) {
                            self.proc_state.selected = Some(pr.identity);
                        }
                        self.proc_state.search = pid.to_string();
                        self.active_view = NavView::Processes;
                    }
                });
            self.step_capture_tour(ctx, snap.tick);
            return;
        }

        // ── Top Bar ─────────────────────────────────────────────────────────
        egui::TopBottomPanel::top("rt_top_bar")
            .frame(
                egui::Frame::none()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(12.0, 6.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(self.active_view.label())
                            .font(prop(14.5))
                            .strong()
                            .color(p.text),
                    );
                    ui.label(
                        egui::RichText::new(self.active_view.subtitle())
                            .font(prop(11.0))
                            .color(p.text_muted),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Settings").clicked() {
                            self.open_settings_modal();
                        }
                        if ui
                            .selectable_label(self.config.always_on_top, "Pin")
                            .on_hover_text("Always on top")
                            .clicked()
                        {
                            self.config.always_on_top = !self.config.always_on_top;
                            let _ = self.config.save();
                        }
                        if ui
                            .small_button("Mini")
                            .on_hover_text("Toggle compact floating view (Ctrl+M)")
                            .clicked()
                        {
                            self.toggle_mini_mode(ctx);
                        }

                        // Quick TMOG Update Speed / Freeze selector (High / Normal / Low / Paused)
                        let speed_lbl = if self.paused_ui {
                            "Paused"
                        } else if self.config.refresh_interval_ms <= 350 {
                            "High"
                        } else if self.config.refresh_interval_ms <= 1250 {
                            "Normal"
                        } else {
                            "Low"
                        };
                        let mut new_ms: Option<u64> = None;
                        let mut set_pause: Option<bool> = None;
                        egui::ComboBox::from_id_salt("top_speed_cb")
                            .selected_text(egui::RichText::new(speed_lbl).size(10.5))
                            .width(64.0)
                            .show_ui(ui, |ui| {
                                ui.set_min_width(148.0);
                                if ui
                                    .selectable_label(
                                        !self.paused_ui && self.config.refresh_interval_ms <= 350,
                                        "High (250 ms)",
                                    )
                                    .clicked()
                                {
                                    new_ms = Some(250);
                                    set_pause = Some(false);
                                }
                                if ui
                                    .selectable_label(
                                        !self.paused_ui
                                            && self.config.refresh_interval_ms > 350
                                            && self.config.refresh_interval_ms <= 1250,
                                        "Normal (1000 ms)",
                                    )
                                    .clicked()
                                {
                                    new_ms = Some(1000);
                                    set_pause = Some(false);
                                }
                                if ui
                                    .selectable_label(
                                        !self.paused_ui && self.config.refresh_interval_ms > 1250,
                                        "Low (2500 ms)",
                                    )
                                    .clicked()
                                {
                                    new_ms = Some(2500);
                                    set_pause = Some(false);
                                }
                                ui.separator();
                                if ui.selectable_label(self.paused_ui, "Pause / Freeze UI").clicked()
                                {
                                    set_pause = Some(!self.paused_ui);
                                }
                            })
                            .response
                            .on_hover_text("Update speed / freeze UI");
                        if let Some(p_on) = set_pause {
                            self.paused_ui = p_on;
                            if p_on {
                                self.frozen_snap = Some(std::sync::Arc::clone(&snap));
                            } else {
                                self.frozen_snap = None;
                            }
                        }
                        if let Some(ms) = new_ms {
                            self.config.refresh_interval_ms = ms;
                            let _ = self.config.save();
                            self.hub.send(HubCommand::UpdateConfig {
                                refresh_ms: ms,
                                reverse_dns: self.config.reverse_dns_enabled,
                                flight_seconds: self.config.flight_recorder_seconds,
                                cpu_spike_threshold: self.config.cpu_spike_threshold,
                                gpu_spike_threshold: self.config.gpu_spike_threshold,
                                flight_archive_enabled: self.config.flight_archive_enabled,
                                flight_archive_max_days: self.config.flight_archive_max_days,
                                flight_archive_max_mb: self.config.flight_archive_max_mb,
                            });
                        }

                        // Quick Theme Switcher
                        let mut theme_pick = self.config.theme;
                        egui::ComboBox::from_id_salt("top_theme_cb")
                            .selected_text(
                                egui::RichText::new(match theme_pick {
                                    ThemeKind::ObsidianDark => "Obsidian",
                                    ThemeKind::PhosphorGreen => "Phosphor",
                                    ThemeKind::AmberCrt => "Amber CRT",
                                    ThemeKind::BlueprintBlue => "Blueprint",
                                    ThemeKind::DaylightLight => "Light",
                                })
                                .size(10.5),
                            )
                            .width(86.0)
                            .show_ui(ui, |ui| {
                                for &tk in ThemeKind::ALL {
                                    ui.selectable_value(&mut theme_pick, tk, tk.label());
                                }
                            });
                        if theme_pick != self.config.theme {
                            self.set_theme(ctx, theme_pick);
                        }

                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("+ Rule")
                                        .size(10.5)
                                        .color(if p.is_light { Color32::WHITE } else { p.extreme_bg })
                                        .strong(),
                                )
                                .fill(p.accent),
                            )
                            .on_hover_text("Create new per-app / per-IP firewall rule (Ctrl+N)")
                            .clicked()
                        {
                            self.rule_modal.open_new(self.config.kill_existing_on_block);
                        }

                        // Admin / Firewall Status Pill or Elevate CTA
                        if snap.elevated {
                            let ok = snap.firewall_summary.available;
                            badge_pill(
                                ui,
                                if ok { "● ADMIN · FW ACTIVE" } else { "● ADMIN" },
                                if ok { p.green } else { p.amber },
                            )
                            .on_hover_text(&snap.firewall_summary.status_detail);
                        } else if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("Elevate (Admin)")
                                        .size(10.5)
                                        .color(crate::ui::theme::best_text_on(p.amber))
                                        .strong(),
                                )
                                .fill(p.amber),
                            )
                            .on_hover_text(
                                "Relaunch as Administrator/root for firewall blocking, byte counters, RTT, and service control",
                            )
                            .clicked()
                        {
                            match crate::elevation::elevate(&["--elevated"]) {
                                Ok(()) => std::process::exit(0),
                                Err(e) => {
                                    self.local_toast = Some((
                                        Instant::now(),
                                        false,
                                        format!("Elevation cancelled/failed: {e}"),
                                    ));
                                }
                            }
                        }

                        // Compact live net readout
                        ui.label(
                            egui::RichText::new(format!(
                                "↓{}  ↑{}",
                                format_rate_compact(snap.net_total_rx_bps),
                                format_rate_compact(snap.net_total_tx_bps)
                            ))
                            .font(mono(10.5))
                            .color(p.green),
                        );
                    });
                });
            });

        // ── Bottom Status Bar (with toast notifications & self-monitoring) ──
        egui::TopBottomPanel::bottom("rt_status_bar")
            .frame(
                egui::Frame::none()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(12.0, 4.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let active_toast = self
                        .local_toast
                        .as_ref()
                        .filter(|(t, _, _)| t.elapsed() < Duration::from_secs(6))
                        .map(|(_, ok, msg)| (*ok, msg.as_str(), false))
                        .or_else(|| {
                            snap.last_feedback.as_ref().and_then(|(ts, ok, msg)| {
                                let age = crate::types::current_timestamp_ms().saturating_sub(*ts);
                                (*ts != self.dismissed_feedback_ts && age < 8_000)
                                    .then_some((*ok, msg.as_str(), true))
                            })
                        });

                    if let Some((ok, msg, is_hub)) = active_toast {
                        ui.label(
                            egui::RichText::new(if ok { "● " } else { "▲ " })
                                .font(mono(10.0))
                                .color(if ok { p.green } else { p.red }),
                        );
                        ui.label(
                            egui::RichText::new(msg)
                                .font(mono(10.0))
                                .color(if ok { p.text } else { p.red }),
                        );
                        if ui.small_button("×").clicked() {
                            if is_hub {
                                if let Some((ts, _, _)) = snap.last_feedback {
                                    self.dismissed_feedback_ts = ts;
                                }
                            } else {
                                self.local_toast = None;
                            }
                        }
                    } else {
                        ui.label(
                            egui::RichText::new(format!(
                                "Telemetry: {}  ·  {}",
                                snap.net_mode_label, snap.hardware.os_name
                            ))
                            .font(mono(9.5))
                            .color(p.text_dim),
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let dbg_btn = egui::Label::new(
                            egui::RichText::new("Debug [F12]")
                                .font(mono(9.3))
                                .color(if self.show_debug_console {
                                    p.accent
                                } else {
                                    p.text_dim
                                }),
                        )
                        .sense(egui::Sense::click());
                        if ui
                            .add(dbg_btn)
                            .on_hover_text(
                                "Open live Debug & Diagnostics log console (F12)\nCLI: RustyTrace.exe --debug",
                            )
                            .clicked()
                        {
                            self.show_debug_console = !self.show_debug_console;
                        }
                        ui.label(
                            egui::RichText::new(format!(
                                "Self {:.1}% CPU / {}  ·  Zoom {:.0}%  ·",
                                snap.self_usage.cpu_pct,
                                format_bytes(snap.self_usage.memory_bytes),
                                self.config.ui_scale * 100.0
                            ))
                            .font(mono(9.5))
                            .color(p.text_dim),
                        );
                        let (ver_text, ver_col) = if self.updater.is_ready_to_relaunch() {
                            (
                                format!("v{} · Relaunch  ·", env!("CARGO_PKG_VERSION")),
                                p.green,
                            )
                        } else if self.updater.has_available_update() {
                            (
                                format!("v{} · Update  ·", env!("CARGO_PKG_VERSION")),
                                p.cyan,
                            )
                        } else {
                            (format!("v{}  ·", env!("CARGO_PKG_VERSION")), p.text_dim)
                        };
                        let ver_btn = egui::Label::new(
                            egui::RichText::new(ver_text).font(mono(9.5)).color(ver_col),
                        )
                        .sense(egui::Sense::click());
                        if ui
                            .add(ver_btn)
                            .on_hover_text("About RustyTrace & Check for Updates (Chrome-style)")
                            .clicked()
                        {
                            self.open_settings_about(true);
                        }
                    });
                });
            });

        // ── Left Dual-Group Navigation Sidebar ──────────────────────────────
        egui::SidePanel::left("rt_sidebar")
            .exact_width(196.0)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(10.0, 10.0)),
            )
            .show(ctx, |ui| {
                // Brand mark
                ui.horizontal(|ui| {
                    let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                    crate::app_icon::paint_logo(ui, logo_r);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(
                            egui::RichText::new("RUSTYTRACE")
                                .font(mono(13.0))
                                .strong()
                                .color(p.text),
                        );
                        ui.label(
                            egui::RichText::new("NETWORK & SYSTEM")
                                .font(mono(8.2))
                                .color(p.accent),
                        );
                    });
                });

                ui.add_space(10.0);

                // Micro live CPU / RAM / NET vitals card in sidebar (right-click changes graph style)
                let mut sidebar_style_changed = false;
                egui::Frame::none()
                    .fill(p.card)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(8.0, 6.0))
                    .show(ui, |ui| {
                        let (sr, sresp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 22.0),
                            Sense::click(),
                        );
                        paint_sparkline_log(
                            ui.painter(),
                            sr,
                            &snap.cpu_log,
                            p.accent,
                            Some(100.0),
                            p.crt_glow,
                            p.is_light,
                            self.config.sidebar_graph_style,
                            self.config.time_axis_mode,
                            TMOG_LINEAR_SPAN_SECS,
                            TMOG_MIN_LOG_SPAN_SECS,
                            TMOG_LOG_KNEE_SECS,
                        );
                        sresp
                            .on_hover_text(format!(
                                "CPU sparkline ({})\nRight-click to change graph style",
                                self.config.sidebar_graph_style.label()
                            ))
                            .context_menu(|ui| {
                                ui.label(
                                    egui::RichText::new("Sidebar Graph Style")
                                        .size(10.0)
                                        .strong()
                                        .color(p.text_muted),
                                );
                                ui.separator();
                                for &st in GraphStyle::ALL {
                                    let lbl = if st == GraphStyle::TmogOscilloscope {
                                        format!("{} (default)", st.label())
                                    } else {
                                        st.label().to_string()
                                    };
                                    if ui
                                        .selectable_value(
                                            &mut self.config.sidebar_graph_style,
                                            st,
                                            lbl,
                                        )
                                        .clicked()
                                    {
                                        sidebar_style_changed = true;
                                        ui.close_menu();
                                    }
                                }
                            });
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("CPU {:.0}%", snap.cpu_global_pct))
                                    .font(mono(9.5))
                                    .color(p.accent),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format!("RAM {:.0}%", snap.ram_pct))
                                        .font(mono(9.5))
                                        .color(p.purple),
                                );
                            });
                        });
                    });
                if sidebar_style_changed {
                    let _ = self.config.save();
                }

                ui.add_space(10.0);

                let active_blocks = snap
                    .rules
                    .iter()
                    .filter(|r| r.enabled && !r.is_expired() && r.action == RuleAction::Block)
                    .count();
                let active_conns = snap.active_tcp_count + snap.active_udp_count;

                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("NETWORK & CONTROL")
                            .font(mono(9.0))
                            .color(p.text_dim),
                    );
                    ui.add_space(3.0);
                    for &view in NavView::NETWORK_GROUP {
                        let badge = match view {
                            NavView::Connections => Some((active_conns.to_string(), p.accent)),
                            NavView::Rules if active_blocks > 0 => {
                                Some((active_blocks.to_string(), p.red))
                            }
                            _ => None,
                        };
                        if sidebar_item(ui, &p, view, self.active_view == view, badge) {
                            self.active_view = view;
                        }
                    }

                    ui.add_space(12.0);
                    ui.label(
                        egui::RichText::new("SYSTEM")
                            .font(mono(9.0))
                            .color(p.text_dim),
                    );
                    ui.add_space(3.0);
                    for &view in NavView::SYSTEM_GROUP {
                        let badge = match view {
                            NavView::Tricorder => Some(("30Hz".to_string(), p.green)),
                            NavView::Processes => {
                                Some((snap.processes.len().to_string(), p.text_muted))
                            }
                            NavView::FlightRecorder => Some((
                                if snap.flight_recording { "REC" } else { "PAU" }.to_string(),
                                if snap.flight_recording { p.red } else { p.amber },
                            )),
                            _ => None,
                        };
                        if sidebar_item(ui, &p, view, self.active_view == view, badge) {
                            self.active_view = view;
                        }
                    }
                });
            });

        // ── Central View Panel ──────────────────────────────────────────────
        let kill_existing = self.config.kill_existing_on_block;
        let anim_time = self.started_at.elapsed().as_secs_f64();

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(p.bg)
                    .inner_margin(egui::Margin::same(10.0)),
            )
            .show(ctx, |ui| match self.active_view {
                NavView::Dashboard => {
                    let res = crate::ui::dashboard::render(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.dashboard_state,
                        kill_existing,
                        anim_time,
                        &mut self.config.dashboard_graph_style,
                        &mut self.config.time_axis_mode,
                    );
                    if res.graph_style_changed {
                        let _ = self.config.save();
                    }
                    if let Some(filter) = res.filter_connections_by {
                        self.conn_state.search = filter;
                    }
                    if let Some(next) = res.navigate_to {
                        self.active_view = next;
                    }
                }
                NavView::TrafficGraph => {
                    let (req, style_changed) = crate::ui::traffic_graph::render(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.graph_state,
                        kill_existing,
                        anim_time,
                        &mut self.config.traffic_graph_style,
                        &mut self.config.time_axis_mode,
                    );
                    if style_changed {
                        let _ = self.config.save();
                    }
                    if let Some(req) = req {
                        self.rule_modal.open_from_request(req, kill_existing);
                    }
                }
                NavView::Connections => {
                    let act = crate::ui::connections_view::render(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.conn_state,
                        kill_existing,
                        self.loaded_trace.as_ref(),
                    );
                    if let Some(req) = act.open_rule {
                        self.rule_modal.open_from_request(req, kill_existing);
                    }
                    if let Some(pid) = act.goto_process_pid {
                        if let Some(pr) = snap.processes.iter().find(|pr| pr.pid == pid) {
                            self.proc_state.selected = Some(pr.identity);
                        }
                        self.proc_state.search = pid.to_string();
                        self.active_view = NavView::Processes;
                    }
                    if let Some(rid) = act.goto_rule_id {
                        self.rules_state.search = rid.to_string();
                        self.active_view = NavView::Rules;
                    }
                    if let Some(tf) = act.load_trace {
                        self.loaded_trace = Some(tf);
                    } else if act.close_trace {
                        self.loaded_trace = None;
                    }
                }
                NavView::Rules => {
                    crate::ui::rules_view::render(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.rules_state,
                        &mut self.rule_modal,
                        kill_existing,
                    );
                }
                NavView::Tricorder => {
                    let ev = self.tricorder_state.render(ctx, ui, &p);
                    if ev.tray_config_changed {
                        self.sync_tray_visibility();
                    }
                    if let Some((ok, msg)) = ev.toast {
                        self.local_toast = Some((Instant::now(), ok, msg));
                    }
                    if let Some(dark) = ev.titlebar_dark_override {
                        sync_native_titlebar_theme(dark);
                        self.last_titlebar_dark = Some(dark);
                    }
                    if let Some(next) = ev.navigate_to {
                        self.active_view = next;
                    }
                }
                NavView::Processes => {
                    let act = crate::ui::processes_view::render(
                        ctx,
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.proc_state,
                        kill_existing,
                        &mut self.config.processes_graph_style,
                        self.config.time_axis_mode,
                        &mut self.show_run_task,
                    );
                    if act.style_changed {
                        let _ = self.config.save();
                    }
                    if let Some(req) = act.open_rule {
                        self.rule_modal.open_from_request(req, kill_existing);
                    }
                    if let Some(filt) = act.goto_connections_filter {
                        self.conn_state.sub_tab =
                            crate::ui::connections_view::ConnSubTab::Connections;
                        self.conn_state.search = filt;
                        self.active_view = NavView::Connections;
                    }
                    if let Some(filt) = act.goto_graph_filter {
                        self.graph_state.search = filt;
                        self.active_view = NavView::TrafficGraph;
                    }
                    if let Some(filt) = act.goto_service_filter {
                        self.sys_state.svc_search = filt;
                        self.active_view = NavView::Services;
                    }
                }
                NavView::Performance => {
                    let res = crate::ui::performance_view::render(
                        ui,
                        &p,
                        &snap,
                        &mut self.perf_state,
                        &mut self.config.performance_graph_style,
                        &mut self.config.time_axis_mode,
                        &mut self.config.show_kernel_times,
                        self.perf_summary_mode,
                    );
                    if res.graph_style_changed {
                        let _ = self.config.save();
                    }
                    if res.toggle_summary_view {
                        self.perf_summary_mode = !self.perf_summary_mode;
                    }
                    if let Some(next) = res.navigate_to {
                        self.active_view = next;
                    }
                    if let Some(pid) = res.goto_process_pid {
                        if let Some(pr) = snap.processes.iter().find(|pr| pr.pid == pid) {
                            self.proc_state.selected = Some(pr.identity);
                        }
                        self.proc_state.search = pid.to_string();
                        self.active_view = NavView::Processes;
                    }
                }
                NavView::FlightRecorder => {
                    if crate::ui::flight_recorder_view::render(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.flight_state,
                        &mut self.config,
                    ) {
                        let _ = self.config.save();
                    }
                }
                NavView::AppHistory => {
                    crate::ui::system_views::render_app_history(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                    );
                }
                NavView::Services => {
                    if let Some(pid) = crate::ui::system_views::render_services(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                    ) {
                        if let Some(pr) = snap.processes.iter().find(|pr| pr.pid == pid) {
                            self.proc_state.selected = Some(pr.identity);
                        }
                        self.proc_state.search = pid.to_string();
                        self.active_view = NavView::Processes;
                    }
                }
                NavView::StartupApps => {
                    crate::ui::system_views::render_startup_apps(
                        ctx,
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                        &mut self.tricorder_state.config,
                    );
                }
                NavView::StorageSmart => {
                    crate::ui::system_views::render_storage_smart(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                    );
                }
                NavView::UsersApps => {
                    crate::ui::system_views::render_users_and_apps(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                    );
                }
                NavView::HardwareBench => {
                    crate::ui::system_views::render_hardware_and_benchmarks(
                        ui,
                        &p,
                        &snap,
                        &self.hub,
                        &mut self.sys_state,
                    );
                }
            });

        // ── Modals ──────────────────────────────────────────────────────────
        crate::ui::rules_view::draw_modal(ctx, &p, &snap, &self.hub, &mut self.rule_modal);
        self.draw_settings_modal(ctx);
        self.draw_debug_console_modal(ctx);
        self.draw_run_task_modal(ctx);
        if self.active_view != NavView::Tricorder {
            let ev = self.tricorder_state.render_detached_modals(ctx, &p);
            if ev.tray_config_changed {
                self.sync_tray_visibility();
            }
            if let Some((ok, msg)) = ev.toast {
                self.local_toast = Some((Instant::now(), ok, msg));
            }
        }

        // ── Optional GPU Framebuffer Capture Tour (`--capture-tour <dir>`) ─
        self.step_capture_tour(ctx, snap.tick);
    }
}

impl RustyTraceApp {
    fn draw_run_task_modal(&mut self, ctx: &egui::Context) {
        if !self.show_run_task {
            return;
        }
        let mut open = true;
        let mut cancel = false;
        let mut run_now = false;
        egui::Window::new("Run New Task")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .min_width(390.0)
            .show(ctx, |ui| {
                ui.label("Program, folder, document, or command:");
                ui.add_space(4.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.run_task_input)
                        .hint_text("e.g. notepad.exe, wt.exe, services.msc")
                        .desired_width(360.0),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    run_now = true;
                }
                #[cfg(windows)]
                {
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut self.run_task_elevated,
                        "Run with Administrator privileges (UAC)",
                    );
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !self.run_task_input.trim().is_empty(),
                            egui::Button::new("OK"),
                        )
                        .clicked()
                    {
                        run_now = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if run_now {
            match crate::platform::launch_new_task(&self.run_task_input, self.run_task_elevated) {
                Ok(()) => {
                    self.local_toast = Some((
                        Instant::now(),
                        true,
                        format!("Started task: {}", self.run_task_input.trim()),
                    ));
                    self.run_task_input.clear();
                    open = false;
                }
                Err(e) => {
                    self.local_toast = Some((Instant::now(), false, e));
                }
            }
        }
        self.show_run_task = open && !cancel;
    }

    fn step_capture_tour(&mut self, ctx: &egui::Context, tick: u64) {
        let Some(ref mut tour) = self.capture_tour else {
            return;
        };

        // Check for incoming screenshot event
        let mut received_img: Option<std::sync::Arc<egui::ColorImage>> = None;
        ctx.input(|i| {
            for ev in &i.events {
                if let egui::Event::Screenshot { image, .. } = ev {
                    received_img = Some(std::sync::Arc::clone(image));
                }
            }
        });

        if let Some(img) = received_img {
            if let Some((name, _, _, _)) = tour.steps.get(tour.index) {
                let path = tour.dir.join(format!("{name}.bmp"));
                let _ = write_color_image_bmp(&path, &img);
                tracing::info!("[CaptureTour] Saved {}", path.display());
            }
            tour.index += 1;
            tour.stage = 0;
            tour.stage_since = Instant::now();
            if tour.index >= tour.steps.len() {
                self.config.theme = tour.orig_theme;
                self.config.flight_gpu_display_mode = tour.orig_flight_gpu_mode;
                self.palette = ThemePalette::from_kind(tour.orig_theme);
                apply_palette(ctx, &self.palette);
                self.last_applied_theme = Some(tour.orig_theme);
                self.tricorder_state.config.set_theme_mode(tour.orig_tc_theme);
                // Keep `self.capture_tour = Some(...)` during close so `close_requested` never
                // overwrites the user's saved `tricorder_layout.json` window placement/theme.
                self.force_quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        let Some((step_name, view, theme_kind, open_modal)) = tour.steps.get(tour.index).copied() else {
            return;
        };
        if self.active_view != view {
            self.active_view = view;
        }
        if self.config.theme != theme_kind {
            self.config.theme = theme_kind;
            self.palette = ThemePalette::from_kind(theme_kind);
            apply_palette(ctx, &self.palette);
            self.last_applied_theme = Some(theme_kind);
        }
        self.mini_mode = step_name == "24_mini_mode";
        self.rules_state.import_open = false;
        self.rules_state.show_tester = false;
        if !matches!(
            step_name,
            "25_proc_affinity_modal" | "26_proc_affinity_modal_light"
        ) {
            self.proc_state.affinity_modal = None;
        }
        if !matches!(
            step_name,
            "28_startup_add_modal_dark" | "29_startup_add_modal_light"
        ) {
            self.sys_state.startup_editor = None;
        }
        if !matches!(
            step_name,
            "31_tricorder_options_dark" | "32_tricorder_options_light"
        ) {
            self.tricorder_state.close_options_modal();
        }
        if !matches!(
            step_name,
            "33_settings_autostart_dark"
                | "34_settings_autostart_light"
                | "35_settings_about_uptodate_dark"
                | "36_settings_about_update_dark"
                | "37_settings_about_update_light"
        ) {
            self.show_settings = false;
        }
        if view == NavView::Tricorder {
            self.tricorder_state.edit_mode = open_modal;
            self.rule_modal.open = false;
            self.tricorder_state.config.set_theme_mode(if theme_kind == ThemeKind::DaylightLight {
                TricorderThemeMode::Light
            } else {
                TricorderThemeMode::Dark
            });
        } else {
            self.tricorder_state.edit_mode = false;
            self.rule_modal.open = open_modal;
        }
        match step_name {
            "03_connections" => {
                self.conn_state.sub_tab = crate::ui::connections_view::ConnSubTab::Connections;
                self.conn_state.selected_key = None;
            }
            "13_conn_inspector" => {
                self.conn_state.sub_tab = crate::ui::connections_view::ConnSubTab::Connections;
                if self.conn_state.selected_key.is_none() {
                    let snap = self.hub.snapshot();
                    if let Some(c) = snap
                        .connections
                        .iter()
                        .find(|c| c.active && !c.state.is_listening() && c.remote_port != 0 && !c.is_local)
                        .or_else(|| snap.connections.iter().find(|c| c.active && c.remote_port != 0))
                    {
                        self.conn_state.selected_key = Some(c.key.clone());
                        self.hub.traceroute.start(&c.remote_ip);
                    }
                }
            }
            "14_conn_dns_cache" => {
                self.conn_state.sub_tab = crate::ui::connections_view::ConnSubTab::DnsCache;
                self.conn_state.selected_key = None;
            }
            "15_conn_domain_matcher" => {
                self.conn_state.sub_tab = crate::ui::connections_view::ConnSubTab::DomainTrie;
                self.conn_state.trie_error = Some("Unclosed regex delimiter (use /pattern/ or /pattern/i)".to_string());
                self.conn_state.trie_result = Some("MATCH (SuffixTrie): 'doubleclick.net'".to_string());
            }
            "16_rules_whatif" => {
                self.rules_state.show_tester = true;
            }
            "17_rules_import_blocklist" => {
                self.rules_state.import_open = true;
                self.rules_state.import_tab = crate::ui::rules_view::RuleImportTab::Blocklist;
                if self.rules_state.import_text.is_empty() {
                    self.rules_state.import_text = "0.0.0.0 ads.example.invalid\n||tracker.example.invalid^\n@@||safe.tracker.example.invalid^\n198.51.100.0/24".to_string();
                }
            }
            "18_rules_import_presets_light" => {
                self.rules_state.import_open = true;
                self.rules_state.import_tab = crate::ui::rules_view::RuleImportTab::Presets;
            }
            "19_proc_inspector" => {
                if self.proc_state.selected.is_none() {
                    let snap = self.hub.snapshot();
                    if let Some(pr) = snap
                        .processes
                        .iter()
                        .find(|p| p.active_connections > 0 && p.parent_pid.is_some())
                        .or_else(|| snap.processes.first())
                    {
                        self.proc_state.selected = Some(pr.identity);
                    }
                }
            }
            "20_perf_memory_bar" => {
                self.perf_state.selected = crate::ui::performance_view::PerfTarget::Memory;
            }
            "21_perf_gpu_vram" => {
                let snap = self.hub.snapshot();
                let gi = if snap.gpus.len() > 1 { 1 } else { 0 };
                self.perf_state.selected = crate::ui::performance_view::PerfTarget::Gpu(gi);
            }
            "22_perf_single_disk" => {
                let snap = self.hub.snapshot();
                if let Some(d) = snap.physical_disks.first() {
                    self.perf_state.selected =
                        crate::ui::performance_view::PerfTarget::Disk(d.instance.clone());
                } else {
                    self.perf_state.selected = crate::ui::performance_view::PerfTarget::DiskIo;
                }
            }
            "23_flight_marker" => {
                let snap = self.hub.snapshot();
                if !snap.flight_frames.iter().any(|f| f.marker_note.is_some()) {
                    self.hub
                        .send(HubCommand::DropFlightMarker("E2E Bookmark".to_string()));
                }
            }
            "25_proc_affinity_modal" | "26_proc_affinity_modal_light" => {
                if self.proc_state.affinity_modal.is_none() {
                    let snap = self.hub.snapshot();
                    let target = snap
                        .processes
                        .iter()
                        .find(|p| p.is_self)
                        .or_else(|| snap.processes.first());
                    if let Some(pr) = target {
                        self.proc_state.selected = Some(pr.identity);
                        crate::ui::processes_view::open_affinity_modal(
                            pr.pid,
                            &pr.name,
                            &snap,
                            &mut self.proc_state,
                        );
                    }
                }
            }
            "27_startup_sequence_dark" => {
                self.sys_state.startup_tab =
                    crate::ui::system_views::StartupSubTab::DelayedSequence;
            }
            "28_startup_add_modal_dark" | "29_startup_add_modal_light" => {
                self.sys_state.startup_tab =
                    crate::ui::system_views::StartupSubTab::DelayedSequence;
                if self.sys_state.startup_editor.is_none() {
                    let mut ed =
                        crate::ui::system_views::StartupItemEditor::new_empty(10);
                    ed.name = "OBS Studio".to_string();
                    ed.command = r"C:\Program Files\obs-studio\bin\64bit\obs64.exe".to_string();
                    ed.args = "--minimize-to-tray".to_string();
                    ed.affinity = crate::core::affinity_rules::AffinityPreset::PhysicalOnly;
                    self.sys_state.startup_editor = Some(ed);
                }
            }
            "30_startup_os_entries_light" => {
                self.sys_state.startup_tab = crate::ui::system_views::StartupSubTab::OsEntries;
            }
            "31_tricorder_options_dark" | "32_tricorder_options_light" => {
                self.tricorder_state.open_options_modal();
                self.tricorder_state
                    .set_options_draft_autostart_preview(true, true);
            }
            "33_settings_autostart_dark" | "34_settings_autostart_light" => {
                if !self.show_settings || self.settings_tab != SettingsTab::General {
                    self.settings_tab = SettingsTab::General;
                    self.settings_autostart.enabled = true;
                    self.settings_autostart.elevated = true;
                    self.settings_autostart.error_text = None;
                    self.show_settings = true;
                }
            }
            "35_settings_about_uptodate_dark" => {
                self.settings_tab = SettingsTab::About;
                self.show_settings = true;
                self.updater.set_preview_status(
                    crate::tricorder::updater::UpdateStatus::UpToDate {
                        current_version: env!("CARGO_PKG_VERSION").to_string(),
                        latest_tag: Some(format!("v{}", env!("CARGO_PKG_VERSION"))),
                        release_url: crate::tricorder::updater::GITHUB_RELEASES_PAGE_URL
                            .to_string(),
                        git_info: None,
                        checked_at: "19:20:00".to_string(),
                    },
                );
            }
            "36_settings_about_update_dark" | "37_settings_about_update_light" => {
                self.settings_tab = SettingsTab::About;
                self.show_settings = true;
                self.updater.set_preview_status(
                    crate::tricorder::updater::UpdateStatus::UpdateAvailable {
                        current_version: env!("CARGO_PKG_VERSION").to_string(),
                        release: Some(crate::tricorder::updater::ReleaseInfo {
                            tag_name: "v1.2.0".to_string(),
                            name: "RustyTrace v1.2.0".to_string(),
                            html_url: crate::tricorder::updater::GITHUB_RELEASES_PAGE_URL
                                .to_string(),
                            published_at: "2026-12-06".to_string(),
                            body: "- Elevated Task Scheduler login autostart\n- Chrome-style About & SHA-256 verified self-updater\n- Cross-platform Linux/macOS improvements".to_string(),
                            asset_name: Some("RustyTrace-Windows-x64.zip".to_string()),
                            asset_url: Some(
                                "https://github.com/DaWasteh/RustyTrace/releases/download/v1.2.0/RustyTrace-Windows-x64.zip".to_string(),
                            ),
                            asset_size: 7_101_184,
                            checksums_url: Some(
                                "https://github.com/DaWasteh/RustyTrace/releases/download/v1.2.0/SHA256SUMS.txt".to_string(),
                            ),
                        }),
                        git_info: None,
                        release_newer: true,
                        git_behind: 0,
                        checked_at: "19:20:05".to_string(),
                    },
                );
            }
            "38_flight_gpu_combined_dark" => {
                self.config.flight_gpu_display_mode = crate::types::FlightGpuDisplayMode::Combined;
                self.flight_state.archive_panel_open = false;
                self.flight_state.archived_replay = None;
            }
            "39_flight_gpu_separate_dark" | "40_flight_gpu_separate_light" => {
                self.config.flight_gpu_display_mode = crate::types::FlightGpuDisplayMode::Separate;
                self.flight_state.archive_panel_open = false;
                self.flight_state.archived_replay = None;
            }
            "41_flight_archive_dark" | "42_flight_archive_light" => {
                self.config.flight_gpu_display_mode = crate::types::FlightGpuDisplayMode::Combined;
                self.flight_state.archive_panel_open = true;
                self.flight_state.archive_loaded_once = true;
                self.flight_state.archive_tab = if step_name.ends_with("_light") {
                    crate::ui::flight_recorder_view::ArchiveTab::SpikeEvents
                } else {
                    crate::ui::flight_recorder_view::ArchiveTab::Sessions
                };
                if self.flight_state.archive_sessions.is_empty() {
                    let now_ms = crate::types::current_timestamp_ms();
                    self.flight_state.archive_sessions = vec![
                        crate::telemetry::flight_recorder::FlightArchiveSessionSummary {
                            file_name: "flight_20261207_181500_workstation.rtflight.json".into(),
                            started_ms: now_ms.saturating_sub(1_800_000),
                            ended_ms: now_ms.saturating_sub(120_000),
                            hostname: "WORKSTATION".into(),
                            frame_count: 1680,
                            file_size_bytes: 2_480_120,
                            spike_count: 4,
                            marker_count: 1,
                            peak_cpu_pct: 94.2,
                            peak_ram_pct: 81.5,
                            gpu_peaks: vec![
                                crate::telemetry::flight_recorder::FlightGpuPeakSummary {
                                    gpu_index: 0,
                                    gpu_name: "AMD Radeon RX 9070 XT".into(),
                                    vendor: "AMD".into(),
                                    peak_util_pct: 97.4,
                                    avg_util_pct: 41.2,
                                    peak_vram_pct: Some(89.5),
                                    peak_temp_c: Some(68.0),
                                    spike_count: 3,
                                    load_spike_count: 3,
                                    vram_spike_count: 0,
                                    peak_frame_idx: 420,
                                },
                                crate::telemetry::flight_recorder::FlightGpuPeakSummary {
                                    gpu_index: 1,
                                    gpu_name: "AMD Radeon AI PRO R9700".into(),
                                    vendor: "AMD".into(),
                                    peak_util_pct: 93.1,
                                    avg_util_pct: 52.0,
                                    peak_vram_pct: Some(96.8),
                                    peak_temp_c: Some(64.0),
                                    spike_count: 2,
                                    load_spike_count: 1,
                                    vram_spike_count: 1,
                                    peak_frame_idx: 812,
                                },
                            ],
                        },
                    ];
                }
                if self.flight_state.archive_spike_events.is_empty() {
                    let now_ms = crate::types::current_timestamp_ms();
                    self.flight_state.archive_spike_events = vec![
                        crate::telemetry::flight_recorder::FlightSpikeLogEntry {
                            timestamp_ms: now_ms.saturating_sub(360_000),
                            session_file: "flight_20261207_181500_workstation.rtflight.json".into(),
                            frame_seq: 812,
                            cpu_pct: 58.0,
                            ram_pct: 79.4,
                            net_rx_bps: 1_250_000.0,
                            net_tx_bps: 180_000.0,
                            disk_read_bps: 0.0,
                            disk_write_bps: 0.0,
                            spikes: vec![crate::telemetry::flight_recorder::SpikeKind::GpuSpike],
                            gpu_spikes: vec![
                                crate::telemetry::flight_recorder::GpuSpikeEvent {
                                    gpu_index: 1,
                                    gpu_name: "Radeon AI PRO R9700".into(),
                                    utilization_pct: 93.1,
                                    vram_pct: Some(96.8),
                                    kind: crate::telemetry::flight_recorder::GpuSpikeReason::VramHigh,
                                },
                            ],
                            marker_note: Some("LLM batch inference".into()),
                            top_cpu_process: Some("llama-server.exe (8412) 41.2%".into()),
                            top_net_process: None,
                        },
                        crate::telemetry::flight_recorder::FlightSpikeLogEntry {
                            timestamp_ms: now_ms.saturating_sub(610_000),
                            session_file: "flight_20261207_181500_workstation.rtflight.json".into(),
                            frame_seq: 420,
                            cpu_pct: 94.2,
                            ram_pct: 74.0,
                            net_rx_bps: 420_000.0,
                            net_tx_bps: 90_000.0,
                            disk_read_bps: 0.0,
                            disk_write_bps: 0.0,
                            spikes: vec![
                                crate::telemetry::flight_recorder::SpikeKind::CpuSpike,
                                crate::telemetry::flight_recorder::SpikeKind::GpuSpike,
                            ],
                            gpu_spikes: vec![
                                crate::telemetry::flight_recorder::GpuSpikeEvent {
                                    gpu_index: 0,
                                    gpu_name: "RX 9070 XT".into(),
                                    utilization_pct: 97.4,
                                    vram_pct: Some(89.5),
                                    kind: crate::telemetry::flight_recorder::GpuSpikeReason::LoadHigh,
                                },
                            ],
                            marker_note: None,
                            top_cpu_process: Some("shader_compile.exe (3104) 72.5%".into()),
                            top_net_process: None,
                        },
                    ];
                }
            }
            _ => {}
        }

        let wait_needed = if tour.index == 0 {
            Duration::from_millis(3200)
        } else if step_name == "13_conn_inspector" {
            Duration::from_millis(2800)
        } else if view == NavView::Tricorder && !open_modal {
            Duration::from_millis(1200)
        } else {
            Duration::from_millis(450)
        };
        if tour.stage == 0 && (tour.index > 0 || tick >= 3) && tour.stage_since.elapsed() >= wait_needed {
            tour.stage = 1;
            tour.stage_since = Instant::now();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        } else if tour.stage == 1 && tour.stage_since.elapsed() >= Duration::from_secs(3) {
            // Timeout fallback so tour never hangs
            tour.index += 1;
            tour.stage = 0;
            tour.stage_since = Instant::now();
            if tour.index >= tour.steps.len() {
                // Restore original themes so capture-tour timeouts never overwrite user config.
                self.config.theme = tour.orig_theme;
                self.config.flight_gpu_display_mode = tour.orig_flight_gpu_mode;
                self.palette = ThemePalette::from_kind(tour.orig_theme);
                apply_palette(ctx, &self.palette);
                self.tricorder_state.config.set_theme_mode(tour.orig_tc_theme);
                self.force_quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
        ctx.request_repaint();
    }
}

/// Zero-dependency 24-bit BMP writer for `egui::ColorImage` screenshots.
fn write_color_image_bmp(path: &std::path::Path, img: &egui::ColorImage) -> std::io::Result<()> {
    let w = img.size[0] as u32;
    let h = img.size[1] as u32;
    let row_raw = w * 3;
    let row_pad = (4 - (row_raw % 4)) % 4;
    let pixel_bytes = (row_raw + row_pad) * h;
    let file_size = 54 + pixel_bytes;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(-(h as i32)).to_le_bytes()); // top-down
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&pixel_bytes.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for y in 0..h as usize {
        for x in 0..w as usize {
            let c = img.pixels[y * w as usize + x];
            out.push(c.b());
            out.push(c.g());
            out.push(c.r());
        }
        for _ in 0..row_pad {
            out.push(0);
        }
    }
    std::fs::write(path, out)
}

fn sidebar_item(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    view: NavView,
    active: bool,
    badge: Option<(String, Color32)>,
) -> bool {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 28.0), Sense::click());
    let painter = ui.painter();

    if active {
        painter.rect_filled(rect, Rounding::same(6.0), with_alpha(p.accent, 34));
        painter.rect_stroke(
            rect,
            Rounding::same(6.0),
            Stroke::new(1.0_f32, with_alpha(p.accent, 115)),
        );
        let pill = egui::Rect::from_min_max(
            egui::pos2(rect.min.x + 1.0, rect.min.y + 5.0),
            egui::pos2(rect.min.x + 3.5, rect.max.y - 5.0),
        );
        painter.rect_filled(pill, Rounding::same(2.0), p.accent);
    } else if resp.hovered() {
        painter.rect_filled(rect, Rounding::same(6.0), p.card_hover);
    }

    painter.text(
        egui::pos2(rect.min.x + 11.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        view.glyph(),
        mono(11.0),
        if active { p.accent } else { p.text_muted },
    );
    painter.text(
        egui::pos2(rect.min.x + 28.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        view.label(),
        prop(11.8),
        if active { p.text } else { p.text_muted },
    );

    if let Some((txt, col)) = badge {
        let item_bg = if active {
            p.row_selected
        } else if resp.hovered() {
            p.card_hover
        } else {
            p.sidebar
        };
        let fill_a = if p.is_light { 24 } else { 36 };
        let badge_bg = crate::ui::theme::blend_over(with_alpha(col, fill_a), item_bg);
        let badge_fg = crate::ui::theme::ensure_contrast(col, badge_bg, 4.7);
        let g = painter.layout_no_wrap(txt, mono(9.0), badge_fg);
        let bw = g.size().x + 8.0;
        let bh = 15.0;
        let br = egui::Rect::from_center_size(
            egui::pos2(rect.max.x - bw * 0.5 - 6.0, rect.center().y),
            Vec2::new(bw, bh),
        );
        painter.rect_filled(br, Rounding::same(3.5), badge_bg);
        painter.rect_stroke(
            br,
            Rounding::same(3.5),
            Stroke::new(
                0.8_f32,
                crate::ui::theme::blend_over(with_alpha(badge_fg, 90), item_bg),
            ),
        );
        painter.galley(
            br.min + Vec2::new(4.0, (bh - g.size().y) * 0.5),
            g,
            badge_fg,
        );
    }

    resp.clicked()
}
