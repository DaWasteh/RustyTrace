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

    let quoted_args: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                (*a).to_string()
            }
        })
        .collect();
    let params_str = quoted_args.join(" ");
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
