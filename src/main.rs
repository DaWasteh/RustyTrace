#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
/// RustyTrace — Main Entry Point
///
/// Cross-platform network monitor, per-app & per-IP firewall controller
/// (Windows WFP, Linux nftables + cgroup v2, macOS pf), and system monitor.
///
/// Usage:
///     rustytrace                    Run GUI application
///     rustytrace --elevate          Relaunch elevated (Admin / root) once if not already elevated
///     rustytrace --snapshot         Print live JSON system + network telemetry snapshot and exit
///     rustytrace --verify-firewall  Run live elevated firewall self-test (permanent + temp TTL + cleanup)
///     rustytrace --cleanup-firewall Purge all RustyTrace kernel firewall filters (WFP/nft/pf)
///     rustytrace --install-assoc    Register .rtrace file association (Windows)
///     rustytrace --uninstall-assoc  Remove .rtrace file association (Windows)
///     rustytrace file.rtrace        Open a saved .rtrace trace file
///     rustytrace --help             Show usage
use std::env;
use std::path::PathBuf;
use std::time::Duration;

use rustytrace::{error, trace_file, ui};
use tracing::{error, info};

struct DebugBootFlags {
    debug_mode: bool,
    want_console: bool,
    log_level: Option<String>,
    raw_debug_flags: Vec<String>,
    clean_args: Vec<String>,
}

fn extract_debug_flags(raw: &[String]) -> DebugBootFlags {
    let mut debug_mode = false;
    let mut want_console = false;
    let mut log_level = None;
    let mut raw_debug_flags = Vec::new();
    let mut clean_args = Vec::with_capacity(raw.len());
    if let Some(first) = raw.first() {
        clean_args.push(first.clone());
    }
    let mut i = 1;
    while i < raw.len() {
        let a = raw[i].as_str();
        match a {
            "--debug" => {
                debug_mode = true;
                want_console = true;
                raw_debug_flags.push(raw[i].clone());
            }
            "--console" => {
                want_console = true;
                raw_debug_flags.push(raw[i].clone());
            }
            "--log-level" => {
                raw_debug_flags.push(raw[i].clone());
                if let Some(val) = raw.get(i + 1) {
                    log_level = Some(val.clone());
                    raw_debug_flags.push(val.clone());
                    i += 1;
                }
            }
            _ if a.starts_with("--log-level=") => {
                let val = &a["--log-level=".len()..];
                if !val.is_empty() {
                    log_level = Some(val.to_string());
                }
                raw_debug_flags.push(raw[i].clone());
            }
            "--elevated" => {
                // Strip internal elevation marker so forwarded CLI subcommands still dispatch normally.
            }
            _ => clean_args.push(raw[i].clone()),
        }
        i += 1;
    }
    DebugBootFlags {
        debug_mode,
        want_console,
        log_level,
        raw_debug_flags,
        clean_args,
    }
}

fn main() -> error::Result<()> {
    let raw_args: Vec<String> = env::args().collect();
    let boot = extract_debug_flags(&raw_args);
    let args = boot.clean_args;

    if boot.debug_mode && env::var_os("RUST_BACKTRACE").is_none() {
        env::set_var("RUST_BACKTRACE", "1");
    }

    #[cfg(windows)]
    let console_attached = setup_windows_console(&args, boot.want_console);
    #[cfg(not(windows))]
    let console_attached = true;

    let is_capture_tour = args.iter().any(|a| a == "--capture-tour");
    let is_cli_only = args.get(1).is_some_and(|a| {
        matches!(
            a.as_str(),
            "--help"
                | "help"
                | "-h"
                | "--snapshot"
                | "--cleanup-firewall"
                | "--verify-firewall"
                | "--service"
                | "--install-svc"
                | "--uninstall-svc"
                | "--install-assoc"
                | "install-assoc"
                | "--uninstall-assoc"
                | "uninstall-assoc"
                | "--install-autostart"
                | "--install-autostart-admin"
                | "--uninstall-autostart"
                | "--uninstall-autostart-admin"
        )
    });

    let configured_level = boot.log_level.clone().unwrap_or_else(|| {
        if boot.debug_mode {
            "debug".to_string()
        } else {
            rustytrace::config::AppConfig::load()
                .map(|c| c.log_level)
                .unwrap_or_else(|_| "info".to_string())
        }
    });
    rustytrace::diagnostics::init(&configured_level, boot.debug_mode, console_attached);
    rustytrace::diagnostics::install_panic_hook(!is_capture_tour && !is_cli_only);
    // NOTE: Stale `.update-old` rollback backup cleanup is deferred until the GUI has
    // stayed alive for 5 seconds (mirrors System Tricorder v2.8.0 / Updater.lean).

    let diag = rustytrace::diagnostics::runtime_info();
    info!(
        "RustyTrace v{} starting (pid={}, elevated={}, debug={}, log_level={}, log={})",
        diag.version,
        diag.pid,
        diag.elevated,
        diag.debug_mode,
        diag.log_level,
        diag.log_file.display()
    );

    if args.len() > 1 {
        match args[1].as_str() {
            "--help" | "help" | "-h" => {
                print_usage();
                return Ok(());
            }
            "--snapshot" => {
                return run_snapshot_cli();
            }
            "--cleanup-firewall" => {
                return run_cleanup_firewall_cli();
            }
            "--verify-firewall" => {
                return run_verify_firewall_cli();
            }
            "--service" => {
                return rustytrace::service::windows_service::run_as_service();
            }
            "--install-svc" => {
                return rustytrace::service::windows_service::install_service();
            }
            "--uninstall-svc" => {
                return rustytrace::service::windows_service::uninstall_service();
            }
            "--install-assoc" | "install-assoc" => {
                install_file_association();
                return Ok(());
            }
            "--uninstall-assoc" | "uninstall-assoc" => {
                uninstall_file_association();
                return Ok(());
            }
            "--install-autostart" => {
                return run_install_autostart_cli(&args[2..], false);
            }
            "--install-autostart-admin" => {
                return run_install_autostart_cli(&args[2..], true);
            }
            "--uninstall-autostart" => {
                return run_uninstall_autostart_cli(false);
            }
            "--uninstall-autostart-admin" => {
                return run_uninstall_autostart_cli(true);
            }
            "--elevate" => {
                // Only elevate if not already elevated (prevents repeated UAC prompts).
                if !rustytrace::winmanifest::is_elevated() {
                    let forward: Vec<&str> = std::iter::once("--elevated")
                        .chain(boot.raw_debug_flags.iter().map(String::as_str))
                        .chain(args.iter().skip(2).map(String::as_str))
                        .collect();
                    if let Err(e) = rustytrace::elevation::elevate(&forward) {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            return Ok(());
                        }
                        return Err(error::AppError::IoError(e));
                    }
                    return Ok(());
                }
                return dispatch_gui_flags(&args[2..]);
            }
            "--view" | "--theme" | "--capture-tour" | "--renderer" | "--start-normal"
            | "--start-maximized" | "--maximized" | "--start-minimized" | "--minimized"
            | "--start-tray" | "--delay" | "--run-startup-queue" => {
                return dispatch_gui_flags(&args[1..]);
            }
            other if other.starts_with("--delay=") => {
                return dispatch_gui_flags(&args[1..]);
            }
            other => {
                let path = PathBuf::from(other);
                if path.exists() || trace_file::TraceFile::is_rtrace_file(&path) {
                    return open_trace_file(&path);
                }
                eprintln!("Unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    run_gui(None, None, None, None, None, false)
}

fn dispatch_gui_flags(rest: &[String]) -> error::Result<()> {
    let mut view = None;
    let mut theme = None;
    let mut tour = None;
    let mut trace_path: Option<PathBuf> = None;
    let startup_mode = rustytrace::tricorder::autostart::parse_startup_mode_arg(rest);
    let startup_delay = rustytrace::tricorder::autostart::parse_startup_delay_arg(rest);
    let run_startup_queue = rustytrace::tricorder::autostart::has_run_startup_queue_arg(rest);
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--view" => {
                if let Some(v) = rest.get(i + 1) {
                    view = parse_nav_view(v);
                    i += 1;
                }
            }
            "--theme" => {
                if let Some(t) = rest.get(i + 1) {
                    theme = parse_theme_kind(t);
                    i += 1;
                }
            }
            "--capture-tour" => {
                if let Some(d) = rest.get(i + 1) {
                    tour = Some(PathBuf::from(d));
                    i += 1;
                }
            }
            "--renderer" => {
                if let Some(r) = rest.get(i + 1) {
                    env::set_var("RUSTYTRACE_RENDERER", r);
                    i += 1;
                }
            }
            "--delay" => {
                if rest.get(i + 1).is_some() {
                    i += 1;
                }
            }
            "--start-normal" | "--start-maximized" | "--maximized" | "--start-minimized"
            | "--minimized" | "--start-tray" | "--run-startup-queue" => {}
            other if other.starts_with("--delay=") => {}
            other => {
                let p = PathBuf::from(other);
                if p.exists() || trace_file::TraceFile::is_rtrace_file(&p) {
                    trace_path = Some(p);
                }
            }
        }
        i += 1;
    }
    if startup_delay > 0 {
        info!("Delaying startup by {startup_delay}s (--delay)");
        std::thread::sleep(Duration::from_secs(startup_delay as u64));
    }
    if let Some(p) = trace_path {
        let trace = trace_file::TraceFile::load(&p).map_err(|e| {
            error!("Failed to load trace file '{}': {}", p.display(), e);
            error::AppError::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid trace file: {e}"),
            ))
        })?;
        return run_gui(Some(trace), view, theme, tour, startup_mode, run_startup_queue);
    }
    run_gui(None, view, theme, tour, startup_mode, run_startup_queue)
}

fn parse_nav_view(s: &str) -> Option<ui::app::NavView> {
    use ui::app::NavView;
    match s.to_lowercase().as_str() {
        "dashboard" | "summary" => Some(NavView::Dashboard),
        "graph" | "traffic" => Some(NavView::TrafficGraph),
        "connections" | "flows" => Some(NavView::Connections),
        "rules" | "firewall" => Some(NavView::Rules),
        "processes" | "procs" => Some(NavView::Processes),
        "tricorder" | "system-tricorder" | "systricorder" => Some(NavView::Tricorder),
        "performance" | "perf" => Some(NavView::Performance),
        "flight" | "flight_recorder" | "flight-recorder" | "recorder" => Some(NavView::FlightRecorder),
        "history" => Some(NavView::AppHistory),
        "services" => Some(NavView::Services),
        "startup" => Some(NavView::StartupApps),
        "storage" | "smart" => Some(NavView::StorageSmart),
        "users" | "apps" => Some(NavView::UsersApps),
        "hardware" | "bench" => Some(NavView::HardwareBench),
        _ => None,
    }
}

fn parse_theme_kind(s: &str) -> Option<rustytrace::ThemeKind> {
    use rustytrace::ThemeKind;
    match s.to_lowercase().as_str() {
        "obsidian" | "dark" => Some(ThemeKind::ObsidianDark),
        "phosphor" | "green" | "crt" => Some(ThemeKind::PhosphorGreen),
        "amber" => Some(ThemeKind::AmberCrt),
        "blueprint" | "blue" => Some(ThemeKind::BlueprintBlue),
        "light" | "daylight" => Some(ThemeKind::DaylightLight),
        _ => None,
    }
}

fn print_usage() {
    println!("RustyTrace v{} — Network Monitor, Firewall & System Monitor", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Usage:");
    println!("  rustytrace                    Run GUI application");
    println!("  rustytrace --view <name>      Open a specific view (dashboard, graph, connections, rules, tricorder, ...)");
    println!("  rustytrace --theme <name>     Override theme (obsidian, phosphor, amber, blueprint, light)");
    println!("  rustytrace --start-normal     Start with last saved window placement");
    println!("  rustytrace --start-maximized  Start maximized (--maximized)");
    println!("  rustytrace --start-minimized  Start minimized or in system tray (--minimized)");
    println!("  rustytrace --start-tray       Start hidden directly in the system tray");
    println!("  rustytrace --delay <secs>     Wait N seconds (0..=600) before opening the GUI");
    println!("  rustytrace --run-startup-queue Run the configured delayed autostart app sequence");
    println!("  rustytrace --elevate          Relaunch with Administrator / root privileges");
    println!("  rustytrace --debug            Enable debug logging + live debug console window");
    println!("  rustytrace --console          Attach or open a live console window for logs");
    println!("  rustytrace --log-level <lvl>  Set log level (error, warn, info, debug, trace)");
    println!("  rustytrace --renderer <name>  Prefer renderer: wgpu (Vulkan) or glow (OpenGL)");
    println!("  rustytrace --snapshot         Print live telemetry JSON summary & exit");
    println!("  rustytrace --verify-firewall  Live elevated end-to-end firewall blocking test");
    println!("  rustytrace --cleanup-firewall Remove all RustyTrace kernel firewall filters");
    println!("  rustytrace --install-assoc    Register .rtrace file association (Windows)");
    println!("  rustytrace --uninstall-assoc  Unregister .rtrace file association (Windows)");
    println!("  rustytrace --install-autostart       Enable standard per-user login autostart");
    println!("  rustytrace --install-autostart-admin Enable elevated login autostart via Task Scheduler (Windows)");
    println!("  rustytrace --uninstall-autostart     Remove login autostart (standard + Windows Task Scheduler)");
    println!("  rustytrace file.rtrace        Open a saved .rtrace trace file");
    println!("  rustytrace --help             Show this help");
}

fn run_install_autostart_cli(rest: &[String], elevated: bool) -> error::Result<()> {
    use rustytrace::tricorder::autostart::{
        has_run_startup_queue_arg, parse_startup_delay_arg, parse_startup_mode_arg,
        set_os_autostart_full, StartupMode,
    };
    use rustytrace::tricorder::config::{AutostartMode, TricorderConfig};

    let mode = match parse_startup_mode_arg(rest) {
        Some(StartupMode::Maximized) => AutostartMode::Maximized,
        Some(StartupMode::Minimized | StartupMode::Tray) => AutostartMode::Minimized,
        Some(StartupMode::Normal) | None => AutostartMode::Normal,
    };
    let delay_secs = parse_startup_delay_arg(rest);
    let run_queue = has_run_startup_queue_arg(rest);
    let mut open_tricorder = false;
    let mut user_override: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--view" => {
                if let Some(v) = rest.get(i + 1) {
                    open_tricorder = matches!(
                        v.to_lowercase().as_str(),
                        "tricorder" | "system-tricorder" | "systricorder"
                    );
                    i += 1;
                }
            }
            "--user" => {
                if let Some(u) = rest.get(i + 1) {
                    user_override = Some(u.clone());
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let res: Result<(), String> = if elevated {
        #[cfg(windows)]
        {
            if user_override.is_some() || rustytrace::winmanifest::is_elevated() {
                let exe =
                    std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"));
                exe.and_then(|p| {
                    rustytrace::tricorder::autostart::install_windows_elevated_task(
                        &p,
                        mode,
                        open_tricorder,
                        delay_secs,
                        run_queue,
                        user_override.as_deref(),
                    )
                })
            } else {
                set_os_autostart_full(true, true, mode, open_tricorder, delay_secs, run_queue)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = &user_override;
            Err("Elevated Task Scheduler autostart is only supported on Windows. Use --install-autostart on Linux/macOS.".to_string())
        }
    } else {
        set_os_autostart_full(true, false, mode, open_tricorder, delay_secs, run_queue)
    };

    match res {
        Ok(()) => {
            // Skip mutating tricorder_layout.json when invoked as a delegated `--user` UAC helper
            // from the GUI (the calling GUI process saves the user's own config immediately after).
            if user_override.is_none() {
                let mut cfg = TricorderConfig::load_default();
                cfg.autostart = true;
                cfg.autostart_elevated = elevated && cfg!(windows);
                cfg.autostart_mode = mode;
                cfg.autostart_open_tricorder = open_tricorder;
                cfg.autostart_delay_secs = delay_secs;
                let _ = cfg.save_default();
            }
            if elevated {
                println!(
                    "Enabled elevated login autostart (Windows Task Scheduler: \\{}).",
                    rustytrace::tricorder::autostart::WINDOWS_TASK_NAME
                );
            } else {
                println!("Enabled per-user login autostart.");
            }
            Ok(())
        }
        Err(msg) => {
            error!("Autostart installation failed: {msg}");
            eprintln!("Error: {msg}");
            std::process::exit(1);
        }
    }
}

fn run_uninstall_autostart_cli(admin_task_only: bool) -> error::Result<()> {
    let res: Result<(), String> = if admin_task_only {
        #[cfg(windows)]
        {
            rustytrace::tricorder::autostart::remove_windows_elevated_task()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    } else {
        rustytrace::tricorder::autostart::set_os_autostart_full(
            false,
            false,
            rustytrace::tricorder::config::AutostartMode::Normal,
            false,
            0,
            false,
        )
    };

    match res {
        Ok(()) => {
            if !admin_task_only {
                let mut cfg = rustytrace::tricorder::config::TricorderConfig::load_default();
                cfg.autostart = false;
                cfg.autostart_elevated = false;
                let _ = cfg.save_default();
            }
            println!("Removed RustyTrace login autostart entry.");
            Ok(())
        }
        Err(msg) => {
            error!("Autostart removal failed: {msg}");
            eprintln!("Error: {msg}");
            std::process::exit(1);
        }
    }
}

/// Collect one real telemetry snapshot via `TelemetryHub` and print a compact JSON report.
fn run_snapshot_cli() -> error::Result<()> {
    let mut cfg = rustytrace::config::AppConfig::default();
    cfg.refresh_interval_ms = 300;
    cfg.reverse_dns_enabled = false;
    let hub = rustytrace::telemetry::TelemetryHub::start(&cfg);
    // Wait up to 4s for two samples so CPU & rates stabilize
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(100));
        if hub.snapshot().tick >= 2 {
            break;
        }
    }
    let s = hub.snapshot();
    let report = serde_json::json!({
        "os": s.hardware.os_name,
        "os_version": s.hardware.os_version,
        "arch": s.hardware.architecture,
        "elevated": s.elevated,
        "cpu_brand": s.hardware.cpu_brand,
        "cpu_logical": s.hardware.cpu_logical_cores,
        "p_cores": s.hardware.p_core_count,
        "e_cores": s.hardware.e_core_count,
        "cpu_pct": s.cpu_global_pct,
        "ram_used_bytes": s.ram_used_bytes,
        "ram_total_bytes": s.ram_total_bytes,
        "gpu_count": s.gpus.len(),
        "gpus": s.gpus.iter().map(|g| serde_json::json!({
            "name": g.name,
            "vendor": g.vendor,
            "vram_used": g.vram_used_bytes,
            "vram_total": g.vram_total_bytes,
            "util_pct": g.utilization_pct,
        })).collect::<Vec<_>>(),
        "process_count": s.processes.len(),
        "nic_count": s.nics.len(),
        "disk_count": s.disks.len(),
        "active_tcp": s.active_tcp_count,
        "active_udp": s.active_udp_count,
        "listening": s.listening_count,
        "dns_cached": s.dns_entries.len(),
        "etw_events": s.etw_events,
        "net_mode": s.net_mode_label,
        "firewall_backend": s.firewall_summary.backend_name,
        "firewall_available": s.firewall_summary.available,
        "flight_frames": s.flight_frames.len(),
        "power": s.power.status_label,
        "thermals_count": s.thermals.len(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Remove all RustyTrace kernel filters safely.
fn run_cleanup_firewall_cli() -> error::Result<()> {
    let mut driver = rustytrace::platform::create_firewall_driver();
    if !rustytrace::winmanifest::is_elevated() {
        eprintln!("ERROR: Administrator / root privileges required for --cleanup-firewall.");
        std::process::exit(1);
    }
    driver.initialize().map_err(error::AppError::WfpError)?;
    let removed = driver
        .purge_all_rustytrace_filters()
        .map_err(error::AppError::WfpError)?;
    println!("OK: Removed {removed} RustyTrace kernel firewall filter(s).");
    Ok(())
}

/// Live end-to-end kernel firewall self-test (MUST be run elevated / Admin / root).
///
/// Verifies against a local loopback TCP listener (127.0.0.1:<ephemeral>) — ZERO external traffic needed!
/// 1. Baseline TCP connect succeeds.
/// 2. Installs a **temporary** (3s TTL) per-app + per-IP+port BLOCK rule for the current exe -> TCP connect FAILS (blocked by kernel!).
/// 3. Waits for TTL expiry + removes filter -> TCP connect SUCCEEDS again!
/// 4. Installs a **permanent** per-app + per-IP+port BLOCK rule -> verifies kernel filter count increases & TCP connect FAILS!
/// 5. Removes the permanent rule & verifies ZERO test filters remain!
fn run_verify_firewall_cli() -> error::Result<()> {
    use rustytrace::core::rule_engine::AccessRule;
    use rustytrace::types::{RuleAction, RuleDirection, RuleProtocol};
    use std::net::{SocketAddr, TcpListener, TcpStream};

    if !rustytrace::winmanifest::is_elevated() {
        eprintln!("ERROR: --verify-firewall requires Administrator (Windows) or root (Linux/macOS).");
        std::process::exit(1);
    }

    let exe = env::current_exe()?.to_string_lossy().into_owned();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let target_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Accept connections in background so connect succeeds cleanly when allowed
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = std::sync::Arc::clone(&stop);
    let _ = listener.set_nonblocking(true);
    let srv = std::thread::spawn(move || {
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = listener.accept();
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let try_connect = || -> bool {
        TcpStream::connect_timeout(&target_addr, Duration::from_millis(600)).is_ok()
    };

    println!("[1/5] Baseline TCP connect to {target_addr}...");
    assert!(try_connect(), "Baseline loopback TCP connect failed unexpectedly!");
    println!("      PASS (connected)");

    let mut driver = rustytrace::platform::create_firewall_driver();
    let init_msg = driver.initialize().map_err(error::AppError::WfpError)?;
    println!("[INFO] Driver: {init_msg}");
    let baseline_filters = driver.count_installed_filters().unwrap_or(0);

    // 2. Temporary per-app + per-IP + port block (2s TTL)
    println!("[2/5] Installing TEMPORARY (2s TTL) per-app BLOCK for 127.0.0.1:{port}...");
    let mut temp_rule = AccessRule::new_app_ip(
        999_001,
        &exe,
        "rustytrace",
        "127.0.0.1",
        RuleAction::Block,
        RuleDirection::Outbound,
        Some(2),
    );
    temp_rule.remote_port = Some(port);
    temp_rule.protocol = RuleProtocol::Tcp;
    let temp_handle = driver
        .apply_rule(&temp_rule, &[])
        .map_err(error::AppError::WfpError)?;
    println!("      State: {:?}", temp_handle.state);
    let after_temp_filters = driver.count_installed_filters().unwrap_or(0);
    assert!(
        after_temp_filters > baseline_filters,
        "Expected kernel filter count to increase (before={baseline_filters}, after={after_temp_filters})"
    );
    let blocked_temp = !try_connect();
    println!(
        "      TCP connect blocked while temp rule active? {}",
        blocked_temp
    );

    // 3. Wait for TTL expiry and remove
    println!("[3/5] Waiting for 2s TTL expiry & removing temporary rule...");
    std::thread::sleep(Duration::from_millis(2200));
    assert!(temp_rule.is_expired(), "Temporary rule should now be expired");
    driver
        .remove_rule(temp_rule.rule_id, &temp_handle)
        .map_err(error::AppError::WfpError)?;
    assert!(
        try_connect(),
        "TCP connect should succeed again after temp rule expired & was removed!"
    );
    println!("      PASS (auto-unblocked & reconnected)");

    // 4. Permanent per-app + per-IP + port block
    println!("[4/5] Installing PERMANENT per-app BLOCK for 127.0.0.1:{port}...");
    let mut perm_rule = AccessRule::new_app_ip(
        999_002,
        &exe,
        "rustytrace",
        "127.0.0.1",
        RuleAction::Block,
        RuleDirection::Outbound,
        None,
    );
    perm_rule.remote_port = Some(port);
    perm_rule.protocol = RuleProtocol::Tcp;
    let perm_handle = driver
        .apply_rule(&perm_rule, &[])
        .map_err(error::AppError::WfpError)?;
    println!("      State: {:?}", perm_handle.state);
    let blocked_perm = !try_connect();
    println!(
        "      TCP connect blocked while perm rule active? {}",
        blocked_perm
    );

    // 5. Cleanup permanent test rule
    println!("[5/5] Removing test permanent rule & verifying clean kernel state...");
    driver
        .remove_rule(perm_rule.rule_id, &perm_handle)
        .map_err(error::AppError::WfpError)?;
    let final_filters = driver.count_installed_filters().unwrap_or(0);
    assert_eq!(
        final_filters, baseline_filters,
        "Expected kernel filter count back to baseline ({baseline_filters}), got {final_filters}"
    );
    assert!(
        try_connect(),
        "TCP connect should succeed after permanent rule removal!"
    );

    // Also test ETW/EStats brief capture
    let mut mon = rustytrace::platform::create_net_monitor();
    let conns = mon.poll_connections();
    std::thread::sleep(Duration::from_millis(400));
    let _ = mon.poll_connections();
    println!(
        "[INFO] Monitor mode: {} | Sockets: {} | ETW events: {}",
        mon.mode_label(),
        conns.len(),
        mon.etw_events_captured()
    );

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv.join();

    if !blocked_temp || !blocked_perm {
        eprintln!(
            "FAIL: Kernel did not block loopback connect (temp={blocked_temp}, perm={blocked_perm})."
        );
        std::process::exit(1);
    }

    println!("All firewall checks passed (0 leftover filters).");
    Ok(())
}

#[cfg(windows)]
fn setup_windows_console(args: &[String], want_debug_console: bool) -> bool {
    let wants_cli_output = want_debug_console
        || args.get(1).is_some_and(|a| {
            matches!(
                a.as_str(),
                "--help"
                    | "help"
                    | "-h"
                    | "--snapshot"
                    | "--cleanup-firewall"
                    | "--verify-firewall"
                    | "--install-svc"
                    | "--uninstall-svc"
                    | "--install-assoc"
                    | "install-assoc"
                    | "--uninstall-assoc"
                    | "uninstall-assoc"
                    | "--install-autostart"
                    | "--install-autostart-admin"
                    | "--uninstall-autostart"
                    | "--uninstall-autostart-admin"
                    | "--capture-tour"
            )
        });
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn AllocConsole() -> i32;
        fn SetConsoleTitleW(lp_console_title: *const u16) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
    }
    unsafe {
        // Preserve piped/redirected stdout/stderr handles so callers capturing logs keep them.
        let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
        let h_err = GetStdHandle(STD_ERROR_HANDLE);
        let has_inherited = (h_out != 0 && h_out != -1) || (h_err != 0 && h_err != -1);
        if has_inherited {
            return true;
        }
        if !wants_cli_output {
            return false;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            return true;
        }
        if want_debug_console && AllocConsole() != 0 {
            let title: Vec<u16> = "RustyTrace — Debug Console\0".encode_utf16().collect();
            let _ = SetConsoleTitleW(title.as_ptr());
            return true;
        }
        false
    }
}

#[cfg(windows)]
fn install_file_association() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let set_reg_sz = |subkey: &str, name: Option<&str>, value: &str| -> Result<(), String> {
        let sk_w = to_wide(subkey);
        let mut hkey = HKEY::default();
        unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sk_w.as_ptr()),
                Some(0),
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
            .ok()
            .map_err(|e| format!("RegCreateKeyExW({subkey}): {e}"))?;
        }
        let val_w = to_wide(value);
        let bytes =
            unsafe { std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2) };
        let name_w = name.map(to_wide);
        let name_ptr = name_w
            .as_ref()
            .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
        let rc = unsafe { RegSetValueExW(hkey, name_ptr, Some(0), REG_SZ, Some(bytes)) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        rc.ok()
            .map_err(|e| format!("RegSetValueExW({subkey}): {e}"))
    };

    let exe_path = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to get executable path: {e}");
            return;
        }
    };
    let exe_str = exe_path.to_string_lossy();
    let open_cmd = format!("\"{exe_str}\" \"%1\"");
    let default_icon = format!("\"{exe_str}\",0");

    let steps = [
        (r"Software\Classes\.rtrace", None, "RustyTrace.Trace"),
        (
            r"Software\Classes\.rtrace",
            Some("Content Type"),
            "application/json",
        ),
        (
            r"Software\Classes\RustyTrace.Trace",
            None,
            "RustyTrace Network Trace",
        ),
        (
            r"Software\Classes\RustyTrace.Trace\DefaultIcon",
            None,
            default_icon.as_str(),
        ),
        (
            r"Software\Classes\RustyTrace.Trace\shell\open\command",
            None,
            open_cmd.as_str(),
        ),
    ];
    for (sk, name, val) in steps {
        if let Err(e) = set_reg_sz(sk, name, val) {
            eprintln!("Failed to install .rtrace file association: {e}");
            return;
        }
    }
    println!("Installed .rtrace file association.");
}

#[cfg(not(windows))]
fn install_file_association() {
    println!("Registry file association is only applicable on Windows.");
}

#[cfg(windows)]
fn uninstall_file_association() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};

    for subkey in [
        r"Software\Classes\.rtrace",
        r"Software\Classes\RustyTrace.Trace",
    ] {
        let sk_w: Vec<u16> = OsStr::new(subkey)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(sk_w.as_ptr()));
        }
    }
    println!("Removed .rtrace file association.");
}

#[cfg(not(windows))]
fn uninstall_file_association() {
    println!("Registry file association is only applicable on Windows.");
}

fn open_trace_file(path: &PathBuf) -> error::Result<()> {
    let trace = trace_file::TraceFile::load(path).map_err(|e| {
        error!("Failed to load trace file '{}': {}", path.display(), e);
        error::AppError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid trace file: {e}"),
        ))
    })?;
    info!(
        "Loaded trace file: {} ({} flows)",
        path.display(),
        trace.metadata.flow_count
    );
    run_gui(Some(trace), None, None, None, None, false)
}

/// Verify a saved window rect intersects at least one active display so disconnecting a
/// secondary monitor never restores the window off-screen.
fn window_rect_on_active_monitor(x: f32, y: f32, w: f32, h: f32) -> bool {
    if !x.is_finite() || !y.is_finite() || !w.is_finite() || !h.is_finite() {
        return false;
    }
    if x < -16_000.0 || y < -16_000.0 || x > 16_000.0 || y > 16_000.0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::RECT;
        use windows::Win32::Graphics::Gdi::{MonitorFromRect, MONITOR_DEFAULTTONULL};
        // Check a conservative strip around the title bar / top of the window so the user
        // can always reach and drag it even after monitor rearrangement or DPI changes.
        let left = x.round() as i32;
        let top = y.round() as i32;
        let right = left.saturating_add((w.max(120.0)).round() as i32);
        let bottom = top.saturating_add((h.clamp(48.0, 180.0)).round() as i32);
        let rect = RECT {
            left,
            top,
            right,
            bottom,
        };
        let hmon = unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONULL) };
        !hmon.is_invalid()
    }
    #[cfg(not(windows))]
    {
        x > -4000.0 && y > -4000.0 && x < 8000.0 && y < 4500.0
    }
}

fn run_gui(
    trace_file: Option<trace_file::TraceFile>,
    initial_view: Option<ui::app::NavView>,
    theme_override: Option<rustytrace::ThemeKind>,
    capture_tour: Option<PathBuf>,
    startup_mode: Option<rustytrace::tricorder::autostart::StartupMode>,
    run_startup_queue: bool,
) -> error::Result<()> {
    let title = if trace_file.is_some() {
        "RustyTrace — Trace Viewer"
    } else if rustytrace::winmanifest::is_elevated() {
        "RustyTrace — Network & System Monitor [Admin]"
    } else {
        "RustyTrace — Network & System Monitor"
    };

    let tc_cfg = rustytrace::tricorder::config::TricorderConfig::load_default();
    let mut vp = egui::ViewportBuilder::default()
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([640.0, 360.0])
        .with_title(title);
    if let Some(icon) = rustytrace::app_icon::viewport_icon_data() {
        vp = vp.with_icon(icon);
    }

    if capture_tour.is_none() {
        if let Some(ref w) = tc_cfg.window {
            let win_w = if w.width.is_finite() {
                w.width.clamp(640.0, 7680.0)
            } else {
                1440.0
            };
            let win_h = if w.height.is_finite() {
                w.height.clamp(360.0, 4320.0)
            } else {
                900.0
            };
            vp = vp.with_inner_size([win_w, win_h]);
            if let (Some(x), Some(y)) = (w.x, w.y) {
                if window_rect_on_active_monitor(x, y, win_w, win_h) {
                    vp = vp.with_position([x, y]);
                }
            }
            if startup_mode.is_none() && w.placement == "maximized" {
                vp = vp.with_maximized(true);
            }
        }
        if matches!(
            startup_mode,
            Some(rustytrace::tricorder::autostart::StartupMode::Maximized)
        ) {
            vp = vp.with_maximized(true);
        }
    }

    #[cfg(windows)]
    let launch_order: Vec<eframe::Renderer> = {
        let pref = env::var("RUSTYTRACE_RENDERER")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match pref.as_str() {
            "glow" | "gl" | "opengl" => vec![eframe::Renderer::Glow, eframe::Renderer::Wgpu],
            _ => vec![eframe::Renderer::Wgpu, eframe::Renderer::Glow],
        }
    };
    #[cfg(not(windows))]
    let launch_order: Vec<eframe::Renderer> = vec![eframe::Renderer::Glow];

    let mut last_err: Option<String> = None;
    for (idx, renderer) in launch_order.iter().copied().enumerate() {
        let mut native_options = eframe::NativeOptions {
            viewport: vp.clone(),
            renderer,
            // Under Windows OpenGL (`glow`), disable synchronous WGL vsync to avoid AMD multi-GPU
            // swap stalls alongside DX12 games (egui already paces repaints via target_fps).
            vsync: !(cfg!(windows) && renderer == eframe::Renderer::Glow),
            ..Default::default()
        };
        #[cfg(windows)]
        if renderer == eframe::Renderer::Wgpu {
            native_options.wgpu_options = eframe::egui_wgpu::WgpuConfiguration {
                wgpu_setup: eframe::egui_wgpu::WgpuSetup::CreateNew {
                    supported_backends: wgpu::Backends::VULKAN,
                    power_preference: wgpu::PowerPreference::None,
                    device_descriptor: std::sync::Arc::new(|adapter| {
                        let ainfo = adapter.get_info();
                        let label = format!("wgpu ({:?}) — {}", ainfo.backend, ainfo.name);
                        tracing::info!(
                            "Selected GPU adapter: {} (driver: {} {})",
                            label,
                            ainfo.driver,
                            ainfo.driver_info
                        );
                        rustytrace::diagnostics::set_active_renderer(label);
                        let base_limits = if ainfo.backend == wgpu::Backend::Gl {
                            wgpu::Limits::downlevel_webgl2_defaults()
                        } else {
                            wgpu::Limits::default()
                        };
                        wgpu::DeviceDescriptor {
                            label: Some("rustytrace-egui-wgpu"),
                            required_features: wgpu::Features::default(),
                            required_limits: wgpu::Limits {
                                max_texture_dimension_2d: base_limits.max_texture_dimension_2d,
                                ..base_limits
                            },
                            memory_hints: wgpu::MemoryHints::default(),
                        }
                    }),
                },
                ..Default::default()
            };
        }

        let tf = trace_file.clone();
        let tour = capture_tour.clone();
        if renderer == eframe::Renderer::Glow {
            rustytrace::diagnostics::set_active_renderer("glow (OpenGL)");
        } else {
            rustytrace::diagnostics::set_active_renderer("wgpu (Vulkan)");
        }
        info!("Initializing eframe GUI with renderer={renderer:?}");
        match eframe::run_native(
            "RustyTrace",
            native_options,
            Box::new(move |cc| {
                Ok(Box::new(ui::app::RustyTraceApp::new_with_startup(
                    cc,
                    tf,
                    initial_view,
                    theme_override,
                    tour,
                    startup_mode,
                    run_startup_queue,
                )))
            }),
        ) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let msg = e.to_string();
                if idx + 1 < launch_order.len() {
                    let note = format!(
                        "{renderer:?} failed ({msg}); fell back to {:?}",
                        launch_order[idx + 1]
                    );
                    rustytrace::diagnostics::record_renderer_fallback(note);
                    tracing::warn!(
                        "Renderer {renderer:?} failed ({msg}); retrying with {:?} fallback...",
                        launch_order[idx + 1]
                    );
                }
                last_err = Some(msg);
            }
        }
    }

    let final_msg = last_err.unwrap_or_else(|| "Failed to initialize GUI renderer".to_string());
    error!("All GUI renderers failed: {final_msg}");
    if capture_tour.is_none() {
        rustytrace::diagnostics::show_fatal_error_dialog(
            "RustyTrace — Startup Error (Renderer)",
            &format!(
                "Failed to start the graphical interface:\n{final_msg}\n\n\
                 Log file:\n{}\n\n\
                 Tip: Try 'RustyTrace.exe --debug --renderer glow'.",
                rustytrace::diagnostics::log_file_path().display()
            ),
        );
    }
    Err(error::AppError::GuiError(final_msg))
}
