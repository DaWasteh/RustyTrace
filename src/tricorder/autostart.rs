//! Cross-platform per-user login autostart & startup-mode CLI flag helpers.
//!
//! Mirrors System Tricorder v2.7.8–v2.7.9 without administrator rights:
//! - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`RustyTrace`)
//! - Linux:   `${XDG_CONFIG_HOME:-~/.config}/autostart/rustytrace.desktop`
//! - macOS:   `~/Library/LaunchAgents/com.rustytrace.app.plist`

use crate::tricorder::config::AutostartMode;
use std::path::{Path, PathBuf};

pub const WINDOWS_RUN_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const WINDOWS_RUN_VALUE_NAME: &str = "RustyTrace";
pub const LINUX_AUTOSTART_FILENAME: &str = "rustytrace.desktop";
pub const MACOS_LAUNCH_AGENT_LABEL: &str = "com.rustytrace.app";
/// Maximum startup delay (seconds) accepted by `--delay` and login autostart entries.
pub const MAX_AUTOSTART_DELAY_SECS: u32 = 600;

const DESKTOP_EXEC_SPECIAL: &str = " \t\n\"'\\><~|&;$*?#()`";

/// Resolved startup window state from CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupMode {
    Normal,
    Maximized,
    Minimized,
    Tray,
}

/// Parse startup window-state CLI flags (last matching flag wins).
/// Supports `--start-normal`, `--start-maximized`, `--maximized`,
/// `--start-minimized`, `--minimized`, and `--start-tray`.
pub fn parse_startup_mode_arg(args: &[String]) -> Option<StartupMode> {
    let mut mode = None;
    for arg in args {
        match arg.as_str() {
            "--start-minimized" | "--minimized" => mode = Some(StartupMode::Minimized),
            "--start-maximized" | "--maximized" => mode = Some(StartupMode::Maximized),
            "--start-tray" => mode = Some(StartupMode::Tray),
            "--start-normal" => mode = Some(StartupMode::Normal),
            _ => {}
        }
    }
    mode
}

/// Parse `--delay <seconds>` (clamped to `0..=MAX_AUTOSTART_DELAY_SECS`, last flag wins).
pub fn parse_startup_delay_arg(args: &[String]) -> u32 {
    let mut delay = 0u32;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--delay" {
            if let Some(raw) = args.get(i + 1) {
                if let Ok(v) = raw.trim().parse::<u32>() {
                    delay = v.min(MAX_AUTOSTART_DELAY_SECS);
                }
                i += 1;
            }
        } else if let Some(rest) = a.strip_prefix("--delay=") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                delay = v.min(MAX_AUTOSTART_DELAY_SECS);
            }
        }
        i += 1;
    }
    delay
}

/// Return `true` when `--run-startup-queue` is present in `args`.
pub fn has_run_startup_queue_arg(args: &[String]) -> bool {
    args.iter().any(|a| a == "--run-startup-queue")
}

pub fn autostart_platform_label() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "System"
    }
}

/// Build the argv list written into the per-user login autostart entry.
pub fn autostart_command(
    executable: &Path,
    mode: AutostartMode,
    open_tricorder: bool,
) -> Vec<String> {
    autostart_command_ex(executable, mode, open_tricorder, 0, false)
}

/// Build the argv list written into the per-user login autostart entry, including optional
/// login startup delay (`--delay <secs>`) and delayed app sequence trigger (`--run-startup-queue`).
pub fn autostart_command_ex(
    executable: &Path,
    mode: AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    run_startup_queue: bool,
) -> Vec<String> {
    let exe_str = executable.to_string_lossy().into_owned();
    let mut cmd = vec![exe_str];
    let clamped_delay = delay_secs.min(MAX_AUTOSTART_DELAY_SECS);
    if clamped_delay > 0 {
        cmd.push("--delay".to_string());
        cmd.push(clamped_delay.to_string());
    }
    if open_tricorder {
        cmd.push("--view".to_string());
        cmd.push("tricorder".to_string());
    }
    match mode {
        AutostartMode::Normal => {}
        AutostartMode::Maximized => cmd.push("--start-maximized".to_string()),
        AutostartMode::Minimized => cmd.push("--start-minimized".to_string()),
    }
    if run_startup_queue {
        cmd.push("--run-startup-queue".to_string());
    }
    cmd
}

/// Format an argv list for a Windows Registry `Run` command line (MSVC quoting rules).
pub fn format_windows_cmdline(args: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let needs_quote = arg.is_empty() || arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"');
        if !needs_quote {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

/// Format an argv list for a Freedesktop `.desktop` `Exec=` line (exact match to `_format_desktop_exec`).
pub fn format_desktop_exec(args: &[String]) -> String {
    let mut formatted = Vec::with_capacity(args.len());
    for raw in args {
        let arg = raw.replace('%', "%%");
        if arg.is_empty() || arg.chars().any(|ch| DESKTOP_EXEC_SPECIAL.contains(ch)) {
            let escaped = arg
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('`', "\\`")
                .replace('$', "\\$");
            formatted.push(format!("\"{escaped}\""));
        } else {
            formatted.push(arg);
        }
    }
    formatted.join(" ")
}

/// Build Freedesktop `.desktop` autostart entry text.
pub fn build_linux_autostart_desktop(cmd: &[String]) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=RustyTrace\n\
         Comment=Network monitor, firewall control & System Tricorder\n\
         Exec={}\n\
         Icon=rustytrace\n\
         Terminal=false\n\
         Categories=Utility;System;\n\
         X-GNOME-Autostart-enabled=true\n",
        format_desktop_exec(cmd)
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build macOS LaunchAgent XML plist contents.
pub fn build_macos_launch_agent_plist(cmd: &[String]) -> String {
    let mut args_xml = String::new();
    for a in cmd {
        args_xml.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(a)));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{MACOS_LAUNCH_AGENT_LABEL}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         {args_xml}\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         \t<key>KeepAlive</key>\n\
         \t<false/>\n\
         \t<key>ProcessType</key>\n\
         \t<string>Interactive</string>\n\
         </dict>\n\
         </plist>\n"
    )
}

pub fn linux_autostart_path() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("autostart").join(LINUX_AUTOSTART_FILENAME)
}

pub fn macos_launch_agent_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist"))
}

/// Install the embedded 256×256 PNG logo into the user's XDG hicolor icon theme on Linux.
#[cfg(target_os = "linux")]
fn install_linux_app_icon() {
    let base = std::env::var("XDG_DATA_HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".local").join("share")));
    let Some(data_home) = base else {
        return;
    };
    let dir = data_home.join("icons").join("hicolor").join("256x256").join("apps");
    if std::fs::create_dir_all(&dir).is_ok() {
        let icon_path = dir.join("rustytrace.png");
        let tmp = dir.join("rustytrace.png.tmp");
        if std::fs::write(&tmp, crate::app_icon::RUSTYTRACE_PNG_BYTES).is_ok() {
            let _ = std::fs::rename(&tmp, &icon_path);
        }
    }
}

/// Register or remove RustyTrace's per-user login autostart entry.
pub fn set_os_autostart(
    enabled: bool,
    mode: AutostartMode,
    open_tricorder: bool,
) -> Result<(), String> {
    set_os_autostart_ex(enabled, mode, open_tricorder, 0, false)
}

/// Register or remove RustyTrace's per-user login autostart entry with optional delay and
/// delayed startup-queue execution flag (`--run-startup-queue`).
pub fn set_os_autostart_ex(
    enabled: bool,
    mode: AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    run_startup_queue: bool,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
            HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
        };
        let to_wide = |s: &str| -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
        };
        let subkey = to_wide(WINDOWS_RUN_REG_PATH);
        let val_name = to_wide(WINDOWS_RUN_VALUE_NAME);
        if enabled {
            let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
            let cmd = format_windows_cmdline(&autostart_command_ex(
                &exe,
                mode,
                open_tricorder,
                delay_secs,
                run_startup_queue,
            ));
            let cmd_w = to_wide(&cmd);
            let bytes = unsafe {
                std::slice::from_raw_parts(cmd_w.as_ptr() as *const u8, cmd_w.len() * 2)
            };
            let mut hkey = HKEY::default();
            let rc = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    Some(0),
                    None,
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    None,
                    &mut hkey,
                    None,
                )
            };
            if let Err(e) = rc.ok() {
                return Err(format!("Could not open registry key: {e}"));
            }
            let set_rc = unsafe {
                RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), Some(0), REG_SZ, Some(bytes))
            };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            set_rc
                .ok()
                .map_err(|e| format!("Could not save autostart entry: {e}"))?;
        } else {
            let mut hkey = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    Some(0),
                    KEY_SET_VALUE,
                    &mut hkey,
                )
            }
            .is_ok()
            {
                let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())) };
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let target = linux_autostart_path();
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            install_linux_app_icon();
            let content = build_linux_autostart_desktop(&autostart_command_ex(
                &exe,
                mode,
                open_tricorder,
                delay_secs,
                run_startup_queue,
            ));
            let tmp = target.with_extension("tmp");
            std::fs::write(&tmp, content).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        } else if target.exists() {
            let _ = std::fs::remove_file(&target);
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let target = macos_launch_agent_path();
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let content = build_macos_launch_agent_plist(&autostart_command_ex(
                &exe,
                mode,
                open_tricorder,
                delay_secs,
                run_startup_queue,
            ));
            let tmp = target.with_extension("tmp");
            std::fs::write(&tmp, content).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        } else if target.exists() {
            let _ = std::fs::remove_file(&target);
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (enabled, mode, open_tricorder, delay_secs, run_startup_queue);
        Err("Autostart is not supported on this platform.".to_string())
    }
}

/// Return true if RustyTrace's per-user login autostart entry is currently registered.
pub fn is_os_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
            REG_SZ, REG_VALUE_TYPE,
        };
        let to_wide = |s: &str| -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
        };
        let subkey = to_wide(WINDOWS_RUN_REG_PATH);
        let val_name = to_wide(WINDOWS_RUN_VALUE_NAME);
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        }
        .is_err()
        {
            return false;
        }
        let mut len = 0u32;
        let mut kind = REG_VALUE_TYPE::default();
        let ok = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut len),
            )
        }
        .is_ok();
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        ok && kind == REG_SZ && len > 2
    }
    #[cfg(target_os = "linux")]
    {
        linux_autostart_path().is_file()
    }
    #[cfg(target_os = "macos")]
    {
        macos_launch_agent_path().is_file()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}
