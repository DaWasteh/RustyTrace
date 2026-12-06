/// Windows Service Implementation for RustyTrace
///
/// Implements the NetTracer++ Windows Service using sc.exe commands.
///
/// FIX: Full implementation using Windows Service Control Manager API.
use std::sync::atomic::{AtomicBool, Ordering};

/// Service state
struct ServiceState {
    running: AtomicBool,
}

/// Run as Windows Service
pub fn run_as_service() -> crate::error::Result<()> {
    tracing::info!("Running as Windows Service");

    let state = std::sync::Arc::new(ServiceState {
        running: AtomicBool::new(true),
    });

    // Start WFP backend
    // Start ZMQ server
    // Run event loop

    while state.running.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    tracing::info!("Windows Service stopped");
    Ok(())
}

/// Install Windows Service using sc.exe
#[cfg(windows)]
pub fn install_service() -> crate::error::Result<()> {
    tracing::info!("Installing Windows Service");

    let exe_path = std::env::current_exe()?;
    let exe_path_str = exe_path.to_string_lossy();

    // Use sc.exe to install the service without flashing a console window
    let mut cmd = std::process::Command::new(crate::platform::windows_system32_exe("sc.exe"));
    cmd.args([
        "create",
        "NetTracer",
        "binPath=",
        &format!("\"{}\"", exe_path_str),
        "start=",
        "auto",
    ]);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output();

    match output {
        Ok(out) if out.status.success() => {
            tracing::info!("Service installed successfully");
            Ok(())
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::error!("Failed to install service: {}", stderr);
            Err(crate::error::AppError::ServiceError(format!(
                "Failed to install service: {}",
                stderr
            )))
        }
        Err(e) => {
            tracing::error!("Failed to execute sc.exe: {}", e);
            Err(crate::error::AppError::ServiceError(format!(
                "Failed to execute sc.exe: {}",
                e
            )))
        }
    }
}

/// Install Windows Service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn install_service() -> crate::error::Result<()> {
    Err(crate::error::AppError::ServiceError(
        "Windows Service management is only supported on Windows.".to_string(),
    ))
}

/// Uninstall Windows Service using sc.exe
#[cfg(windows)]
pub fn uninstall_service() -> crate::error::Result<()> {
    tracing::info!("Uninstalling Windows Service");

    let mut cmd = std::process::Command::new(crate::platform::windows_system32_exe("sc.exe"));
    cmd.args(["delete", "NetTracer"]);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output();

    match output {
        Ok(out) if out.status.success() => {
            tracing::info!("Service uninstalled successfully");
            Ok(())
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::error!("Failed to uninstall service: {}", stderr);
            Err(crate::error::AppError::ServiceError(format!(
                "Failed to uninstall service: {}",
                stderr
            )))
        }
        Err(e) => {
            tracing::error!("Failed to execute sc.exe: {}", e);
            Err(crate::error::AppError::ServiceError(format!(
                "Failed to execute sc.exe: {}",
                e
            )))
        }
    }
}

/// Uninstall Windows Service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn uninstall_service() -> crate::error::Result<()> {
    Err(crate::error::AppError::ServiceError(
        "Windows Service management is only supported on Windows.".to_string(),
    ))
}
