/// RustyTrace - Main Entry Point
///
/// Pure Rust network traffic monitoring and process filtering using Windows Filtering Platform (WFP).
///
/// Usage:
///     cargo run                    # Run GUI application
///     cargo run --release          # Run optimized
///     cargo run -- --service       # Run as Windows Service
///     cargo run -- --install-svc   # Install Windows Service
///     cargo run -- --uninstall-svc # Uninstall Windows Service
///     rustytrace file.rtrace       # Open a saved trace file
///     rustytrace --elevate         # Re-launch with admin privileges (internal)
///     rustytrace --install-assoc   # Register .rtrace file association
///     rustytrace --uninstall-assoc # Unregister .rtrace file association
use std::env;
use std::path::PathBuf;

use rustytrace::{error, trace_file, ui};
use tracing::{error, info};
use tracing_subscriber::{fmt::Layer, prelude::__tracing_subscriber_SubscriberExt, EnvFilter};

/// Application entry point
fn main() -> error::Result<()> {
    // Initialize logging
    let subscriber = tracing_subscriber::registry()
        .with(Layer::default().with_timer(tracing_subscriber::fmt::time::LocalTime::rfc_3339()))
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")));
    tracing::subscriber::set_global_default(subscriber).expect("Failed to initialize tracing");

    info!("RustyTrace starting...");

    // Parse command line arguments
    let args: Vec<String> = env::args().collect();

    // Handle file association commands first (these don't need admin)
    if args.len() > 1 {
        match args[1].as_str() {
            "--help" | "help" | "-h" => {
                print_usage();
                return Ok(());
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
                // Internal: re-launch self with admin privileges
                if args.len() > 2 {
                    let file_path = &args[2];
                    elevate_and_open(file_path);
                } else {
                    elevate_self();
                }
                return Ok(());
            }
            _ => {
                // Check if it's a file path (or if file association is handled by shell)
                let path = PathBuf::from(&args[1]);
                if path.exists() || trace_file::TraceFile::is_rtrace_file(&path) {
                    // Open trace file — may need elevation for WFP
                    return open_trace_file(&path);
                }
            }
        }
    }

    // Default: Run GUI application
    info!("Starting GUI application");
    run_gui(None)
}

/// Print usage information
fn print_usage() {
    println!("RustyTrace - Network Traffic Monitor");
    println!();
    println!("Usage:");
    println!("  rustytrace                  Run GUI application");
    println!("  rustytrace --service        Run as Windows Service");
    println!("  rustytrace --install-svc    Install Windows Service");
    println!("  rustytrace --uninstall-svc  Uninstall Windows Service");
    println!("  rustytrace file.rtrace      Open a saved trace file");
    println!("  rustytrace --install-assoc  Register .rtrace file association");
    println!("  rustytrace --uninstall-assoc Unregister .rtrace file association");
    println!("  rustytrace --help           Show this help");
}

/// Install .rtrace file association in Windows Registry
fn install_file_association() {
    use std::process::Command;

    let exe_path = env::current_exe()
        .expect("Failed to get executable path");
    let exe_path_str = exe_path.to_string_lossy().replace("'", "''");

    // Build the registry script
    let reg_script = format!(
        r#"Windows Registry Editor Version 5.00

; File association
[HKEY_CURRENT_USER\Software\Classes\.rtrace]
@="RustyTrace.Trace"
"Content Type"="application/json"
"PerceivedType"="document"

[HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace]
@="RustyTrace Network Trace"

[HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\DefaultIcon]
@="{exe_path}\,0"

[HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell]

[HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell\open]

[HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell\open\command]
@="{exe_path}" "%1""#,
        exe_path = exe_path_str
    );

    // Write to a temp .reg file and execute
    let temp_path = env::temp_dir().join("rustytrace_assoc.reg");
    if let Err(e) = std::fs::write(&temp_path, reg_script) {
        error!("Failed to write registry file: {}", e);
        eprintln!("ERROR: Failed to write registry file: {}", e);
        return;
    }

    let output = Command::new("reg.exe")
        .args(["import", temp_path.to_str().unwrap()])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            info!("File association installed successfully");
            println!("✅ .rtrace file association installed!");
            println!("   Double-click a .rtrace file to open it in RustyTrace.");
            println!("   Note: Admin rights will be requested via UAC.");
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            error!("Failed to install file association: {}", stderr);
            eprintln!("ERROR: Failed to install file association: {}", stderr);
        }
        Err(e) => {
            error!("Failed to execute reg.exe: {}", e);
            eprintln!("ERROR: Failed to execute reg.exe: {}", e);
        }
    }

    // Cleanup
    let _ = std::fs::remove_file(&temp_path);
}

/// Uninstall .rtrace file association
fn uninstall_file_association() {
    use std::process::Command;

    let reg_script = r#"Windows Registry Editor Version 5.00

[-HKEY_CURRENT_USER\Software\Classes\.rtrace]
[-HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace]
[-HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\DefaultIcon]
[-HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell]
[-HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell\open]
[-HKEY_CURRENT_USER\Software\Classes\RustyTrace.Trace\shell\open\command]"#;

    let temp_path = env::temp_dir().join("rustytrace_unassoc.reg");
    if let Err(e) = std::fs::write(&temp_path, reg_script) {
        error!("Failed to write registry file: {}", e);
        eprintln!("ERROR: Failed to write registry file: {}", e);
        return;
    }

    let output = Command::new("reg.exe")
        .args(["import", temp_path.to_str().unwrap()])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            info!("File association uninstalled successfully");
            println!("✅ .rtrace file association removed!");
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            error!("Failed to uninstall file association: {}", stderr);
            eprintln!("ERROR: Failed to uninstall file association: {}", stderr);
        }
        Err(e) => {
            error!("Failed to execute reg.exe: {}", e);
            eprintln!("ERROR: Failed to execute reg.exe: {}", e);
        }
    }

    let _ = std::fs::remove_file(&temp_path);
}

/// Re-launch the current executable with admin privileges via UAC
fn elevate_self() {
    match rustytrace::elevation::elevate(&["--elevate"]) {
        Ok(_) => std::process::exit(0),
        Err(e) => {
            eprintln!("ERROR: Failed to elevate: {}", e);
            std::process::exit(1);
        }
    }
}

/// Re-launch with admin privileges and open a specific file
fn elevate_and_open(file_path: &str) {
    let params = vec!["--elevate", file_path];
    match rustytrace::elevation::elevate(&params.iter().map(|s| s.as_ref()).collect::<Vec<_>>()[..]) {
        Ok(_) => std::process::exit(0),
        Err(e) => {
            eprintln!("ERROR: Failed to elevate and open '{}': {}", file_path, e);
            std::process::exit(1);
        }
    }
}

/// Open a trace file — checks admin rights and re-launches if needed
fn open_trace_file(path: &PathBuf) -> error::Result<()> {
    use rustytrace::wfp::WFPBackend;

    // First, try to load the trace file
    let trace = match trace_file::TraceFile::load(path) {
        Ok(t) => t,
        Err(e) => {
            error!("Failed to load trace file '{}': {}", path.display(), e);
            return Err(error::AppError::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid trace file: {}", e),
            )));
        }
    };

    info!("Loaded trace file: {} ({} flows)", path.display(), trace.metadata.flow_count);

    // Check if we have admin rights
    let backend = WFPBackend::new().unwrap_or_default();
    let has_admin = backend.has_admin_rights();

    if !has_admin {
        // Need admin for WFP — elevate and re-open
        info!("No admin rights — elevating to open trace file with WFP");
        drop(backend);
        elevate_and_open(path.to_str().unwrap_or(""));
        // This code is never reached — the process re-launches
        unreachable!();
    }

    // We have admin — run GUI with the trace file
    run_gui(Some(trace))
}

/// Run the GUI application
fn run_gui(trace_file: Option<trace_file::TraceFile>) -> error::Result<()> {
    info!("Initializing GUI...");

    let title = if trace_file.is_some() {
        "RustyTrace - Trace Viewer".to_string()
    } else {
        "RustyTrace Network Monitor".to_string()
    };

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 900.0])
            .with_min_inner_size([800.0, 600.0])
            .with_title(&title),
        ..Default::default()
    };

    eframe::run_native(
        "RustyTrace",
        native_options,
        Box::new(|cc| Ok(Box::new(ui::app::RustyTraceApp::new(cc, trace_file)))),
    )
    .map_err(|e| error::AppError::GuiError(e.to_string()))?;

    info!("GUI application closed");
    Ok(())
}
