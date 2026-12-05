#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
/// RustyTrace OG — Main Entry Point
///
/// Pure Rust cross-platform network monitoring, per-app & per-IP firewall control
/// (Windows WFP, Ubuntu/Linux nftables + cgroup v2, macOS pf), and TMOG-inspired Task Manager.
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
use tracing_subscriber::{fmt::Layer, prelude::__tracing_subscriber_SubscriberExt, EnvFilter};

fn main() -> error::Result<()> {
    let args: Vec<String> = env::args().collect();

    #[cfg(windows)]
    maybe_attach_parent_console(&args);

    let subscriber = tracing_subscriber::registry()
        .with(Layer::default().with_timer(tracing_subscriber::fmt::time::LocalTime::rfc_3339()))
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")));
    let _ = tracing::subscriber::set_global_default(subscriber);

    info!("RustyTrace OG v{} starting...", env!("CARGO_PKG_VERSION"));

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
            "--elevate" => {
                // Only elevate if not already elevated (fixes old infinite UAC loop bug!).
                if !rustytrace::winmanifest::is_elevated() {
                    let forward: Vec<&str> = std::iter::once("--elevated")
                        .chain(args.iter().skip(2).map(String::as_str))
                        .collect();
                    rustytrace::elevation::elevate(&forward).map_err(error::AppError::IoError)?;
                    return Ok(());
                }
                return dispatch_gui_flags(&args[2..]);
            }
            "--elevated" => {
                return dispatch_gui_flags(&args[2..]);
            }
            "--view" | "--theme" | "--capture-tour" | "--start-normal" | "--start-maximized"
            | "--maximized" | "--start-minimized" | "--minimized" | "--start-tray" => {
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

    run_gui(None, None, None, None, None)
}

fn dispatch_gui_flags(rest: &[String]) -> error::Result<()> {
    let mut view = None;
    let mut theme = None;
    let mut tour = None;
    let mut trace_path: Option<PathBuf> = None;
    let startup_mode = rustytrace::tricorder::autostart::parse_startup_mode_arg(rest);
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
            "--start-normal" | "--start-maximized" | "--maximized" | "--start-minimized"
            | "--minimized" | "--start-tray" => {}
            other => {
                let p = PathBuf::from(other);
                if p.exists() || trace_file::TraceFile::is_rtrace_file(&p) {
                    trace_path = Some(p);
                }
            }
        }
        i += 1;
    }
    if let Some(p) = trace_path {
        let trace = trace_file::TraceFile::load(&p).map_err(|e| {
            error!("Failed to load trace file '{}': {}", p.display(), e);
            error::AppError::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid trace file: {e}"),
            ))
        })?;
        return run_gui(Some(trace), view, theme, tour, startup_mode);
    }
    run_gui(None, view, theme, tour, startup_mode)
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
        "flight" | "recorder" => Some(NavView::FlightRecorder),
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
    println!("RustyTrace OG v{} — Network Monitor, Firewall Control & Task Manager", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Usage:");
    println!("  rustytrace                    Run GUI application");
    println!("  rustytrace --view tricorder   Open directly in the System Tricorder tab");
    println!("  rustytrace --start-normal     Start with last saved window placement");
    println!("  rustytrace --start-maximized  Start maximized (--maximized)");
    println!("  rustytrace --start-minimized  Start minimized or in system tray (--minimized)");
    println!("  rustytrace --start-tray       Start hidden directly in the system tray");
    println!("  rustytrace --elevate          Relaunch with Administrator / root privileges");
    println!("  rustytrace --snapshot         Print live telemetry JSON summary & exit");
    println!("  rustytrace --verify-firewall  Live elevated end-to-end firewall blocking test");
    println!("  rustytrace --cleanup-firewall Remove all RustyTrace kernel firewall filters");
    println!("  rustytrace --install-assoc    Register .rtrace file association (Windows)");
    println!("  rustytrace --uninstall-assoc  Unregister .rtrace file association (Windows)");
    println!("  rustytrace file.rtrace        Open a saved .rtrace trace file");
    println!("  rustytrace --help             Show this help");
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

    println!("ALL LIVE KERNEL FIREWALL CHECKS PASSED (0 orphan filters left)!");
    Ok(())
}

#[cfg(windows)]
fn maybe_attach_parent_console(args: &[String]) {
    let wants_cli_output = args.get(1).is_some_and(|a| {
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
                | "--capture-tour"
        )
    });
    if !wants_cli_output {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
    }
    unsafe {
        // Preserve piped/redirected stdout handles; only attach to an interactive parent console
        // when no stdout handle is inherited (standard for IMAGE_SUBSYSTEM_WINDOWS_GUI).
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == -1 {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(windows)]
fn install_file_association() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe_path = env::current_exe().expect("Failed to get executable path");
    let exe_escaped = exe_path.to_string_lossy().replace('\\', "\\\\");
    let reg_script = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\.rtrace]\r\n\
@=\"RustyTrace.Trace\"\r\n\
\"Content Type\"=\"application/json\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\RustyTrace.Trace]\r\n\
@=\"RustyTrace Network Trace\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\RustyTrace.Trace\\shell\\open\\command]\r\n\
@=\"\\\"{exe_escaped}\\\" \\\"%1\\\"\"\r\n"
    );
    let tmp = env::temp_dir().join("rustytrace_assoc.reg");
    if std::fs::write(&tmp, reg_script).is_ok() {
        let out = Command::new("reg.exe")
            .args(["import", tmp.to_str().unwrap_or("")])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match out {
            Ok(o) if o.status.success() => println!("Installed .rtrace file association."),
            Ok(o) => eprintln!("reg.exe failed: {}", String::from_utf8_lossy(&o.stderr)),
            Err(e) => eprintln!("Failed to run reg.exe: {e}"),
        }
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(not(windows))]
fn install_file_association() {
    println!("Registry file association is only applicable on Windows.");
}

#[cfg(windows)]
fn uninstall_file_association() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let reg_script = "Windows Registry Editor Version 5.00\r\n\r\n\
[-HKEY_CURRENT_USER\\Software\\Classes\\.rtrace]\r\n\
[-HKEY_CURRENT_USER\\Software\\Classes\\RustyTrace.Trace]\r\n";
    let tmp = env::temp_dir().join("rustytrace_unassoc.reg");
    if std::fs::write(&tmp, reg_script).is_ok() {
        let _ = Command::new("reg.exe")
            .args(["import", tmp.to_str().unwrap_or("")])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = std::fs::remove_file(&tmp);
        println!("Removed .rtrace file association.");
    }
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
    run_gui(Some(trace), None, None, None, None)
}

fn run_gui(
    trace_file: Option<trace_file::TraceFile>,
    initial_view: Option<ui::app::NavView>,
    theme_override: Option<rustytrace::ThemeKind>,
    capture_tour: Option<PathBuf>,
    startup_mode: Option<rustytrace::tricorder::autostart::StartupMode>,
) -> error::Result<()> {
    let title = if trace_file.is_some() {
        "RustyTrace OG — Trace Viewer"
    } else if rustytrace::winmanifest::is_elevated() {
        "RustyTrace OG — Network Control, Task Manager & Tricorder [ADMIN]"
    } else {
        "RustyTrace OG — Network Control, Task Manager & Tricorder"
    };

    let tc_cfg = rustytrace::tricorder::config::TricorderConfig::load_default();
    let mut vp = egui::ViewportBuilder::default()
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([640.0, 360.0])
        .with_title(title);

    if capture_tour.is_none() {
        if let Some(ref w) = tc_cfg.window {
            vp = vp.with_inner_size([w.width.clamp(640.0, 7680.0), w.height.clamp(360.0, 4320.0)]);
            if let (Some(x), Some(y)) = (w.x, w.y) {
                if x.is_finite() && y.is_finite() && x > -4000.0 && y > -4000.0 {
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

    let native_options = eframe::NativeOptions {
        viewport: vp,
        ..Default::default()
    };

    eframe::run_native(
        "RustyTrace OG",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(ui::app::RustyTraceApp::new_with_startup(
                cc,
                trace_file,
                initial_view,
                theme_override,
                capture_tour,
                startup_mode,
            )))
        }),
    )
    .map_err(|e| error::AppError::GuiError(e.to_string()))?;

    Ok(())
}
