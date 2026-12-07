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
/// Scheduled task name used for elevated Windows login autostart (`RunLevel = HighestAvailable`).
pub const WINDOWS_TASK_NAME: &str = "RustyTrace";
/// Read-only registry cache key probed to check whether `\RustyTrace` exists without spawning `schtasks.exe`.
pub const WINDOWS_TASK_CACHE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\RustyTrace";
pub const LINUX_AUTOSTART_FILENAME: &str = "rustytrace.desktop";
pub const MACOS_LAUNCH_AGENT_LABEL: &str = "com.rustytrace.app";
/// Maximum startup delay (seconds) accepted by `--delay` and login autostart entries.
pub const MAX_AUTOSTART_DELAY_SECS: u32 = 600;

/// Currently registered OS login autostart backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartKind {
    /// No login autostart entry registered.
    None,
    /// Per-user standard login entry (`HKCU\...\Run`, XDG `.desktop`, or macOS `LaunchAgent`).
    Standard,
    /// Windows Task Scheduler logon task (`\RustyTrace`) with `RunLevel = HighestAvailable`.
    ElevatedTask,
}

impl AutostartKind {
    pub fn is_enabled(self) -> bool {
        !matches!(self, AutostartKind::None)
    }

    pub fn is_elevated(self) -> bool {
        matches!(self, AutostartKind::ElevatedTask)
    }

    pub fn badge_label(self) -> &'static str {
        match self {
            AutostartKind::None => "OFF",
            AutostartKind::Standard => "STANDARD",
            AutostartKind::ElevatedTask => "ADMIN TASK",
        }
    }
}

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

fn contains_disallowed_ctrl(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// Validate a Windows Task Scheduler `<UserId>` string (either a canonical SID `S-1-...`
/// or a non-empty `DOMAIN\User` / `User` identifier without control characters).
pub fn is_valid_windows_user_id(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 256 || contains_disallowed_ctrl(s) {
        return false;
    }
    if let Some(rest) = s.strip_prefix("S-1-") {
        return !rest.is_empty()
            && rest
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    }
    !s.chars().any(|c| matches!(c, '<' | '>' | '"' | '\'' | '&'))
}

/// Format raw binary Windows `SID` bytes into canonical `S-<rev>-<auth>-<sub...>` form.
pub fn format_sid_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let sub_count = bytes[1] as usize;
    if sub_count > 15 || bytes.len() < 8 + sub_count * 4 {
        return None;
    }
    let mut authority: u64 = 0;
    for &b in &bytes[2..8] {
        authority = (authority << 8) | u64::from(b);
    }
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

/// Return `true` when `path` appears to live inside a standard Windows admin-protected directory
/// (`Program Files`, `Program Files (x86)`, or `Windows`).
pub fn is_path_in_protected_windows_dir(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let without_verbatim = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
    // Expect `<drive>:\<folder>\...`
    let bytes = without_verbatim.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let rest = &without_verbatim[3..];
    rest.starts_with(r"program files\")
        || rest.starts_with(r"program files (x86)\")
        || rest.starts_with(r"windows\")
}

/// Build a Windows Task Scheduler 1.2 XML definition for elevated login autostart.
///
/// Uses Microsoft's official `LogonTrigger` + `InteractiveToken` + `HighestAvailable` run level
/// (requiring one-time Administrator consent during registration via `schtasks.exe /Create`).
/// Sets `ExecutionTimeLimit=PT0S` (no 72-hour auto-termination), `Priority=5` (normal interactive
/// scheduling), and allows running on battery power.
pub fn build_windows_task_xml(
    user_id: &str,
    executable: &Path,
    args: &[String],
    work_dir: Option<&Path>,
) -> Result<String, String> {
    let uid = user_id.trim();
    if !is_valid_windows_user_id(uid) {
        return Err(format!("Invalid Windows user identifier for scheduled task: '{uid}'"));
    }
    let exe_str = executable.to_string_lossy();
    let exe_trimmed = exe_str.trim();
    if exe_trimmed.is_empty() || contains_disallowed_ctrl(exe_trimmed) {
        return Err("Invalid executable path for scheduled task.".to_string());
    }
    for a in args {
        if contains_disallowed_ctrl(a) {
            return Err("Scheduled task arguments cannot contain control characters.".to_string());
        }
    }

    let uid_xml = xml_escape(uid);
    let cmd_xml = xml_escape(exe_trimmed);
    let args_line = if args.is_empty() {
        String::new()
    } else {
        let joined = format_windows_cmdline(args);
        format!("      <Arguments>{}</Arguments>\r\n", xml_escape(&joined))
    };
    let work_dir_line = match work_dir {
        Some(dir) => {
            let d = dir.to_string_lossy();
            let dt = d.trim();
            if dt.is_empty() || contains_disallowed_ctrl(dt) {
                String::new()
            } else {
                format!("      <WorkingDirectory>{}</WorkingDirectory>\r\n", xml_escape(dt))
            }
        }
        None => String::new(),
    };

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo>\r\n\
         \x20   <Author>RustyTrace</Author>\r\n\
         \x20   <Description>Start RustyTrace automatically with Administrator privileges at Windows logon (configured once with UAC consent).</Description>\r\n\
         \x20 </RegistrationInfo>\r\n\
         \x20 <Triggers>\r\n\
         \x20   <LogonTrigger>\r\n\
         \x20     <Enabled>true</Enabled>\r\n\
         \x20     <UserId>{uid_xml}</UserId>\r\n\
         \x20   </LogonTrigger>\r\n\
         \x20 </Triggers>\r\n\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         \x20     <UserId>{uid_xml}</UserId>\r\n\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>HighestAvailable</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <AllowHardTerminate>true</AllowHardTerminate>\r\n\
         \x20   <StartWhenAvailable>false</StartWhenAvailable>\r\n\
         \x20   <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
         \x20   <IdleSettings>\r\n\
         \x20     <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
         \x20     <RestartOnIdle>false</RestartOnIdle>\r\n\
         \x20   </IdleSettings>\r\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20   <Hidden>false</Hidden>\r\n\
         \x20   <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
         \x20   <WakeToRun>false</WakeToRun>\r\n\
         \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
         \x20   <Priority>5</Priority>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{cmd_xml}</Command>\r\n\
         {args_line}\
         {work_dir_line}\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n"
    ))
}

/// Encode a UTF-8 string as UTF-16LE with leading BOM (`0xFF, 0xFE`), as expected by
/// `schtasks.exe /Create /XML`.
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Build the CLI argument list passed to `rustytrace --install-autostart-admin ...`.
pub fn autostart_admin_cli_args(
    mode: AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    run_startup_queue: bool,
    user_id: Option<&str>,
) -> Vec<String> {
    let mut args = vec!["--install-autostart-admin".to_string()];
    let clamped = delay_secs.min(MAX_AUTOSTART_DELAY_SECS);
    if clamped > 0 {
        args.push("--delay".to_string());
        args.push(clamped.to_string());
    }
    if open_tricorder {
        args.push("--view".to_string());
        args.push("tricorder".to_string());
    }
    match mode {
        AutostartMode::Normal => {}
        AutostartMode::Maximized => args.push("--start-maximized".to_string()),
        AutostartMode::Minimized => args.push("--start-minimized".to_string()),
    }
    if run_startup_queue {
        args.push("--run-startup-queue".to_string());
    }
    if let Some(uid) = user_id.map(str::trim).filter(|s| is_valid_windows_user_id(s)) {
        args.push("--user".to_string());
        args.push(uid.to_string());
    }
    args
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
            tracing::info!("[Autostart] Registered HKCU\\...\\Run\\{WINDOWS_RUN_VALUE_NAME}: {cmd}");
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
                let del_rc = unsafe { RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())) };
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
                if del_rc.is_ok() {
                    tracing::info!("[Autostart] Removed HKCU\\...\\Run\\{WINDOWS_RUN_VALUE_NAME}");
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

/// Resolve the current Windows user's canonical SID string (`S-1-5-21-...`), falling back to
/// `USERDOMAIN\USERNAME` if `TokenUser` lookup fails.
#[cfg(windows)]
pub fn current_windows_user_id() -> Result<String, String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed >= std::mem::size_of::<TOKEN_USER>() as u32 && needed <= 4096 {
                let mut buf = vec![0u8; needed as usize];
                let ok = GetTokenInformation(
                    token,
                    TokenUser,
                    Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
                    needed,
                    &mut needed,
                )
                .is_ok();
                if ok {
                    let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                    let sid_ptr = tu.User.Sid.0 as *const u8;
                    if !sid_ptr.is_null() {
                        // Read revision + sub-authority count header first, then full SID length.
                        let hdr = std::slice::from_raw_parts(sid_ptr, 8);
                        let sub_count = hdr[1] as usize;
                        if sub_count <= 15 {
                            let full = std::slice::from_raw_parts(sid_ptr, 8 + sub_count * 4);
                            if let Some(sid_str) = format_sid_bytes(full) {
                                let _ = CloseHandle(token);
                                return Ok(sid_str);
                            }
                        }
                    }
                }
            }
            let _ = CloseHandle(token);
        }
    }

    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let fallback = if !domain.trim().is_empty() && !user.trim().is_empty() {
        format!("{}\\{}", domain.trim(), user.trim())
    } else {
        user.trim().to_string()
    };
    if is_valid_windows_user_id(&fallback) {
        Ok(fallback)
    } else {
        Err("Could not determine current Windows user SID or account name.".to_string())
    }
}

#[cfg(windows)]
fn run_schtasks_hidden(args: &[&std::ffi::OsStr]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let schtasks = crate::platform::windows_system32_exe("schtasks.exe");
    let output = std::process::Command::new(schtasks)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to execute schtasks.exe: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", output.status.code())
        };
        Err(format!("schtasks.exe failed: {detail}"))
    }
}

/// Return `true` when the elevated `\RustyTrace` Task Scheduler entry exists on Windows.
///
/// Probes `HKLM\...\Schedule\TaskCache\Tree\RustyTrace` directly (no subprocess spawn), treating
/// both `ERROR_SUCCESS` and `ERROR_ACCESS_DENIED` as present.
pub fn is_windows_elevated_task_enabled() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
        };

        let subkey: Vec<u16> = OsStr::new(WINDOWS_TASK_CACHE_KEY)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if rc == ERROR_SUCCESS {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return true;
        }
        rc == ERROR_ACCESS_DENIED
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Register or replace the elevated Windows Task Scheduler logon task (`\RustyTrace`).
///
/// Requires Administrator privileges. Removes any existing per-user `HKCU\...\Run\RustyTrace`
/// entry afterward so RustyTrace is never launched twice on login.
#[cfg(windows)]
pub fn install_windows_elevated_task(
    executable: &Path,
    mode: AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    run_startup_queue: bool,
    user_id_override: Option<&str>,
) -> Result<(), String> {
    if !crate::winmanifest::is_elevated() {
        return Err(
            "Administrator privileges are required to register the elevated Task Scheduler entry."
                .to_string(),
        );
    }
    let user_id = match user_id_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if !is_valid_windows_user_id(raw) {
                return Err(format!("Invalid --user value: '{raw}'"));
            }
            raw.to_string()
        }
        None => current_windows_user_id()?,
    };

    let full_cmd = autostart_command_ex(
        executable,
        mode,
        open_tricorder,
        delay_secs,
        run_startup_queue,
    );
    let mut task_args: Vec<String> = Vec::with_capacity(full_cmd.len());
    task_args.push("--elevated".to_string());
    task_args.extend(full_cmd.into_iter().skip(1));

    let xml = build_windows_task_xml(&user_id, executable, &task_args, executable.parent())?;
    let bytes = encode_utf16le_bom(&xml);

    let tmp_path = std::env::temp_dir().join(format!(
        "rustytrace_autostart_{}_{}.xml",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&tmp_path, &bytes)
        .map_err(|e| format!("Failed to write temporary Task Scheduler XML: {e}"))?;

    use std::ffi::OsStr;
    let res = run_schtasks_hidden(&[
        OsStr::new("/Create"),
        OsStr::new("/TN"),
        OsStr::new(WINDOWS_TASK_NAME),
        OsStr::new("/XML"),
        tmp_path.as_os_str(),
        OsStr::new("/F"),
    ]);
    let _ = std::fs::remove_file(&tmp_path);
    res?;
    tracing::info!(
        "[Autostart] Registered elevated Windows Task Scheduler logon task \\{} (user={}, exe={}, args={:?})",
        WINDOWS_TASK_NAME,
        user_id,
        executable.display(),
        task_args
    );

    // Clear standard HKCU\...\Run entry so Windows does not start a duplicate unelevated instance.
    let _ = set_os_autostart_ex(false, mode, open_tricorder, 0, false);
    Ok(())
}

/// Remove the elevated Windows Task Scheduler logon task (`\RustyTrace`) if present.
///
/// Requires Administrator privileges when the task exists.
#[cfg(windows)]
pub fn remove_windows_elevated_task() -> Result<(), String> {
    if !is_windows_elevated_task_enabled() {
        return Ok(());
    }
    if !crate::winmanifest::is_elevated() {
        return Err(
            "Administrator privileges are required to remove the elevated Task Scheduler entry."
                .to_string(),
        );
    }
    use std::ffi::OsStr;
    run_schtasks_hidden(&[
        OsStr::new("/Delete"),
        OsStr::new("/TN"),
        OsStr::new(WINDOWS_TASK_NAME),
        OsStr::new("/F"),
    ])?;
    tracing::info!("[Autostart] Removed elevated Windows Task Scheduler task \\{WINDOWS_TASK_NAME}");
    Ok(())
}

/// Unified autostart configuration supporting both standard per-user entries and (on Windows)
/// an elevated Task Scheduler logon task (`RunLevel = HighestAvailable`).
///
/// On Windows, when creating or removing the Task Scheduler task from a non-elevated process,
/// prompts once via official UAC (`ShellExecuteExW("runas")`) running the current binary's
/// `--install-autostart-admin` / `--uninstall-autostart-admin` maintenance command.
pub fn set_os_autostart_full(
    enabled: bool,
    elevated: bool,
    mode: AutostartMode,
    open_tricorder: bool,
    delay_secs: u32,
    run_startup_queue: bool,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        if enabled && elevated {
            if crate::winmanifest::is_elevated() {
                let exe =
                    std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
                install_windows_elevated_task(
                    &exe,
                    mode,
                    open_tricorder,
                    delay_secs,
                    run_startup_queue,
                    None,
                )?;
            } else {
                let caller_uid = current_windows_user_id().ok();
                let owned = autostart_admin_cli_args(
                    mode,
                    open_tricorder,
                    delay_secs,
                    run_startup_queue,
                    caller_uid.as_deref(),
                );
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                let code = crate::elevation::elevate_and_wait_hidden(&refs, 30_000)?;
                if code != 0 {
                    return Err(format!(
                        "Elevated Task Scheduler setup exited with code {code}. Check logs/rustytrace.log for details."
                    ));
                }
                // Also remove the caller's own HKCU\...\Run entry (in case UAC ran under another admin account).
                let _ = set_os_autostart_ex(false, mode, open_tricorder, 0, false);
            }
            return Ok(());
        }

        // Disabling autostart or switching back to standard HKCU\...\Run:
        // remove any existing elevated Task Scheduler task first so no duplicate stays behind.
        if is_windows_elevated_task_enabled() {
            if crate::winmanifest::is_elevated() {
                remove_windows_elevated_task()?;
            } else {
                let code = crate::elevation::elevate_and_wait_hidden(
                    &["--uninstall-autostart-admin"],
                    30_000,
                )?;
                if code != 0 {
                    return Err(format!(
                        "Could not remove elevated Task Scheduler entry (exit code {code})."
                    ));
                }
            }
        }
        set_os_autostart_ex(enabled, mode, open_tricorder, delay_secs, run_startup_queue)
    }
    #[cfg(not(windows))]
    {
        let _ = elevated;
        set_os_autostart_ex(enabled, mode, open_tricorder, delay_secs, run_startup_queue)
    }
}

/// Detect which login autostart backend is currently registered on this OS.
pub fn detect_os_autostart_kind() -> AutostartKind {
    #[cfg(windows)]
    {
        if is_windows_elevated_task_enabled() {
            return AutostartKind::ElevatedTask;
        }
        if is_windows_hkcu_run_enabled() {
            AutostartKind::Standard
        } else {
            AutostartKind::None
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_autostart_path().is_file() {
            AutostartKind::Standard
        } else {
            AutostartKind::None
        }
    }
    #[cfg(target_os = "macos")]
    {
        if macos_launch_agent_path().is_file() {
            AutostartKind::Standard
        } else {
            AutostartKind::None
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        AutostartKind::None
    }
}

#[cfg(windows)]
fn is_windows_hkcu_run_enabled() -> bool {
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
    if !ok || kind != REG_SZ || len <= 2 || len > 16_384 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return false;
    }
    let mut buf = vec![0u8; len as usize];
    let ok2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    }
    .is_ok();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if !ok2 {
        return false;
    }
    let words: Vec<u16> = buf[..len as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = words.iter().position(|&c| c == 0).unwrap_or(words.len());
    let text = String::from_utf16_lossy(&words[..end]);
    !text.trim().is_empty()
}

/// Return true if RustyTrace's login autostart entry (standard or elevated Task Scheduler) is registered.
pub fn is_os_autostart_enabled() -> bool {
    detect_os_autostart_kind().is_enabled()
}
