/// Cross-platform privilege elevation helper.
///
/// - Windows: native `ShellExecuteW` with `"runas"` verb (zero PowerShell window flash).
/// - Linux (Ubuntu): `pkexec` (preserving `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`).
/// - macOS: `osascript` `do shell script ... with administrator privileges`.

#[cfg(windows)]
pub fn elevate(args: &[&str]) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe_path = std::env::current_exe()?;
    let verb: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let params_str = crate::tricorder::autostart::format_windows_cmdline(&owned_args);
    let params: Vec<u16> = OsStr::new(&params_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let work_dir: Option<Vec<u16>> = std::env::current_dir()
        .ok()
        .or_else(|| exe_path.parent().map(std::path::Path::to_path_buf))
        .map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        });

    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            if params_str.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params.as_ptr())
            },
            work_dir
                .as_ref()
                .map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
            SW_SHOWNORMAL,
        )
    };

    // ShellExecuteW returns a value > 32 on success.
    if (hinst.0 as isize) > 32 {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("ShellExecuteW runas failed with code {}", hinst.0 as isize),
        ))
    }
}

/// Launch the current executable elevated with `"runas"` (hidden window for CLI maintenance
/// commands such as `--install-autostart-admin`) and wait up to `timeout_ms` for its exit code.
///
/// Returns `Ok(exit_code)` on completion, or an `Err` message distinguishing UAC cancellation
/// from execution failures.
#[cfg(windows)]
pub fn elevate_and_wait_hidden(args: &[&str], timeout_ms: u32) -> Result<u32, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let verb: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let params_str = crate::tricorder::autostart::format_windows_cmdline(&owned_args);
    let params: Vec<u16> = OsStr::new(&params_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let work_dir: Option<Vec<u16>> = exe_path.parent().map(|p| {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: if params_str.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params.as_ptr())
        },
        lpDirectory: work_dir
            .as_ref()
            .map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    let launched = unsafe { ShellExecuteExW(&mut info) };
    if let Err(err) = launched {
        let last = unsafe { GetLastError() };
        if last == ERROR_CANCELLED {
            return Err(
                "Administrator confirmation (UAC) was cancelled — autostart was not changed."
                    .to_string(),
            );
        }
        return Err(format!("Could not request Administrator elevation: {err}"));
    }

    if info.hProcess.is_invalid() {
        return Err("Elevated helper launched without a process handle.".to_string());
    }

    let wait_rc = unsafe { WaitForSingleObject(info.hProcess, timeout_ms) };
    let mut exit_code: u32 = 1;
    let got_code = if wait_rc == WAIT_OBJECT_0 {
        unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) }.is_ok()
    } else {
        false
    };
    unsafe {
        let _ = CloseHandle(info.hProcess);
    }

    if wait_rc != WAIT_OBJECT_0 {
        return Err("Timed out waiting for elevated autostart configuration helper.".to_string());
    }
    if !got_code {
        return Err("Could not read exit code of elevated autostart helper.".to_string());
    }
    Ok(exit_code)
}

#[cfg(target_os = "linux")]
pub fn elevate(args: &[&str]) -> std::io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let mut cmd = std::process::Command::new("pkexec");
    cmd.arg("env");
    for var in [
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "HOME",
        "XDG_CONFIG_HOME",
    ] {
        if let Ok(val) = std::env::var(var) {
            cmd.arg(format!("{var}={val}"));
        }
    }
    cmd.arg(&exe_path);
    for a in args {
        cmd.arg(a);
    }
    cmd.spawn()?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn elevate(args: &[&str]) -> std::io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let mut shell_cmd = format!("'{}'", exe_path.to_string_lossy().replace('\'', "'\\''"));
    for a in args {
        shell_cmd.push_str(&format!(" '{}'", a.replace('\'', "'\\''")));
    }
    shell_cmd.push_str(" >/dev/null 2>&1 &");
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    std::process::Command::new("osascript")
        .args(["-e", &script])
        .spawn()?;
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn elevate(_args: &[&str]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Auto-elevation is not supported on this operating system",
    ))
}
