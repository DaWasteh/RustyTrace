/// RustyTrace - Main Entry Point
///
/// Pure Rust network traffic monitoring and process filtering using WFP.
///
/// Usage:
///     cargo run                    # Run GUI application
///     cargo run --release          # Run optimized
///     cargo run -- --service       # Run as Windows Service
///     cargo run -- --install-svc   # Install Windows Service
///     cargo run -- --uninstall-svc # Uninstall Windows Service
use std::env;

mod config;
mod core;
mod error;
mod ipc;
mod service;
mod types;
mod ui;
mod wfp;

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

    if args.len() > 1 {
        match args[1].as_str() {
            "--service" | "service" => {
                info!("Running as Windows Service");
                return service::run_as_service();
            }
            "--install-svc" | "install-svc" => {
                info!("Installing Windows Service");
                return service::install_service();
            }
            "--uninstall-svc" | "uninstall-svc" => {
                info!("Uninstalling Windows Service");
                return service::uninstall_service();
            }
            "--help" | "help" | "-h" => {
                print_usage();
                return Ok(());
            }
            _ => {
                error!("Unknown argument: {}", args[1]);
                print_usage();
                return Err(error::AppError::CliError(format!(
                    "Unknown argument: {}",
                    args[1]
                )));
            }
        }
    }

    // Default: Run GUI application
    info!("Starting GUI application");
    run_gui()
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
    println!("  rustytrace --help           Show this help");
}

/// Run the GUI application
fn run_gui() -> error::Result<()> {
    info!("Initializing GUI...");

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 900.0])
            .with_min_inner_size([800.0, 600.0])
            .with_title("RustyTrace Network Monitor"),
        ..Default::default()
    };

    eframe::run_native(
        "RustyTrace",
        native_options,
        Box::new(|cc| Ok(Box::new(ui::app::RustyTraceApp::new(cc)))),
    )
    .map_err(|e| error::AppError::GuiError(e.to_string()))?;

    info!("GUI application closed");
    Ok(())
}
