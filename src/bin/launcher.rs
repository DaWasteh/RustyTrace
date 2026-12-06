#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
//! Lightweight GUI launcher for RustyTrace (no console/terminal window).
//!
//! Place the compiled `RustyTrace.exe` in the repository root (next to `target/`).
//! Double-clicking it resolves the freshest local build (`target/release/rustytrace.exe`,
//! falling back to `target/debug/rustytrace.exe` or `dist/rustytrace.exe`) and launches
//! it directly with UAC elevation on Windows (skipping UAC if already running as Admin,
//! if `--no-elevate` / `--elevated` is passed, or for non-interactive info flags).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[cfg(windows)]
const TARGET_BIN_NAME: &str = "rustytrace.exe";
#[cfg(not(windows))]
const TARGET_BIN_NAME: &str = "rustytrace";

#[derive(Debug, PartialEq, Eq)]
struct LaunchPlan {
    skip_elevation: bool,
    forward_args: Vec<OsString>,
}

fn main() -> ExitCode {
    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            show_error(&format!(
                "Could not determine launcher path:\n{e}"
            ));
            return ExitCode::from(1);
        }
    };
    let Some(launcher_dir) = current_exe.parent() else {
        show_error("Could not determine launcher directory.");
        return ExitCode::from(1);
    };

    let Some(target) = resolve_target_exe(launcher_dir, Some(&current_exe)) else {
        show_error(&format!(
            "No RustyTrace build found.\n\n\
             Directory:\n{}\n\n\
             Searched:\n\
             • target\\release\\{TARGET_BIN_NAME}\n\
             • target\\debug\\{TARGET_BIN_NAME}\n\n\
             Run 'cargo build --release' first.",
            launcher_dir.display(),
        ));
        return ExitCode::from(1);
    };

    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let plan = classify_args(&raw_args);

    match launch_target(&target, launcher_dir, &plan) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            show_error(&msg);
            ExitCode::from(1)
        }
    }
}

/// Resolve the preferred RustyTrace executable relative to the launcher directory.
fn resolve_target_exe(launcher_dir: &Path, current_exe: Option<&Path>) -> Option<PathBuf> {
    let candidates = [
        launcher_dir
            .join("target")
            .join("release")
            .join(TARGET_BIN_NAME),
        launcher_dir
            .join("target")
            .join("debug")
            .join(TARGET_BIN_NAME),
        launcher_dir.join("dist").join(TARGET_BIN_NAME),
    ];

    candidates.into_iter().find(|cand| {
        cand.is_file() && current_exe.is_none_or(|cur| !paths_refer_to_same_file(cand, cur))
    })
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    let ca = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        ca.to_string_lossy()
            .eq_ignore_ascii_case(&cb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

fn classify_args(raw_args: &[OsString]) -> LaunchPlan {
    let mut skip_elevation = false;
    let mut forward_args = Vec::with_capacity(raw_args.len());

    for arg in raw_args {
        match arg.to_str() {
            Some("--no-elevate") => {
                skip_elevation = true;
            }
            Some("--elevate") => {
                // Default launcher behaviour already elevates on Windows unless skipped.
            }
            Some("--elevated") => {
                skip_elevation = true;
                forward_args.push(arg.clone());
            }
            _ => forward_args.push(arg.clone()),
        }
    }

    if let Some(first) = forward_args.first().and_then(|s| s.to_str()) {
        if matches!(
            first,
            "--help"
                | "-h"
                | "help"
                | "--snapshot"
                | "--capture-tour"
                | "--install-autostart"
                | "--uninstall-autostart"
        ) {
            skip_elevation = true;
        }
    }

    LaunchPlan {
        skip_elevation,
        forward_args,
    }
}

/// Quote a single argument according to Microsoft CRT / `CommandLineToArgvW` rules.
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_windows_arg(arg: &OsStr) -> String {
    let s = arg.to_string_lossy();
    if !s.is_empty()
        && !s
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return s.into_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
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
    out
}

fn spawn_detached(target: &Path, work_dir: &Path, args: &[OsString]) -> Result<(), String> {
    Command::new(target)
        .args(args)
        .current_dir(work_dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            format!(
                "Could not start RustyTrace:\n{}\n\nError: {e}",
                target.display()
            )
        })
}

#[cfg(windows)]
fn launch_target(target: &Path, work_dir: &Path, plan: &LaunchPlan) -> Result<(), String> {
    if plan.skip_elevation || is_elevated() {
        return spawn_detached(target, work_dir, &plan.forward_args);
    }

    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };

    let mut params_parts = Vec::with_capacity(plan.forward_args.len() + 1);
    params_parts.push("--elevated".to_string());
    for a in &plan.forward_args {
        params_parts.push(quote_windows_arg(a));
    }
    let params_joined = params_parts.join(" ");

    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(target.as_os_str());
    let params = to_wide(OsStr::new(&params_joined));
    let dir = to_wide(work_dir.as_os_str());

    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR(dir.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    let code = hinst.0 as isize;
    if code > 32 {
        return Ok(());
    }
    // `SE_ERR_ACCESSDENIED` (5) is returned when the user cancels the UAC prompt ("Nein").
    if code == 5 {
        return Ok(());
    }
    Err(format!(
        "Could not start RustyTrace with Administrator privileges:\n{}\n\n\
         ShellExecuteW code: {code}\n\
         Tip: Pass '--no-elevate' to start without admin rights.",
        target.display()
    ))
}

#[cfg(not(windows))]
fn launch_target(target: &Path, work_dir: &Path, plan: &LaunchPlan) -> Result<(), String> {
    spawn_detached(target, work_dir, &plan.forward_args)
}

#[cfg(windows)]
fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut TOKEN_ELEVATION as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

#[cfg(windows)]
fn show_error(message: &str) {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let title: Vec<u16> = OsStr::new("RustyTrace Launcher")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let text: Vec<u16> = OsStr::new(message)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_error(message: &str) {
    eprintln!("RustyTrace Launcher: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolve_target_prefers_release_then_debug_then_dist() {
        let base =
            std::env::temp_dir().join(format!("rustytrace_launcher_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("dist")).unwrap();
        assert_eq!(resolve_target_exe(&base, None), None);

        let dist_exe = base.join("dist").join(TARGET_BIN_NAME);
        fs::write(&dist_exe, b"dist").unwrap();
        assert_eq!(resolve_target_exe(&base, None), Some(dist_exe.clone()));

        let dbg_exe = base.join("target").join("debug").join(TARGET_BIN_NAME);
        fs::create_dir_all(dbg_exe.parent().unwrap()).unwrap();
        fs::write(&dbg_exe, b"dbg").unwrap();
        assert_eq!(resolve_target_exe(&base, None), Some(dbg_exe.clone()));

        let rel_exe = base.join("target").join("release").join(TARGET_BIN_NAME);
        fs::create_dir_all(rel_exe.parent().unwrap()).unwrap();
        fs::write(&rel_exe, b"rel").unwrap();
        assert_eq!(resolve_target_exe(&base, None), Some(rel_exe.clone()));

        // Guard against self-launch recursion
        assert_eq!(resolve_target_exe(&base, Some(&rel_exe)), Some(dbg_exe));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn classify_args_handles_elevation_and_info_flags() {
        let mk = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };

        let plain = classify_args(&mk(&["--view", "tricorder"]));
        assert!(!plain.skip_elevation);
        assert_eq!(plain.forward_args, mk(&["--view", "tricorder"]));

        let no_elev = classify_args(&mk(&["--no-elevate", "--theme", "light"]));
        assert!(no_elev.skip_elevation);
        assert_eq!(no_elev.forward_args, mk(&["--theme", "light"]));

        let stripped_elev = classify_args(&mk(&["--elevate", "trace ü.rtrace"]));
        assert!(!stripped_elev.skip_elevation);
        assert_eq!(stripped_elev.forward_args, mk(&["trace ü.rtrace"]));

        let already = classify_args(&mk(&["--elevated", "--view", "graph"]));
        assert!(already.skip_elevation);
        assert_eq!(already.forward_args, mk(&["--elevated", "--view", "graph"]));

        let snap = classify_args(&mk(&["--snapshot"]));
        assert!(snap.skip_elevation);
        assert_eq!(snap.forward_args, mk(&["--snapshot"]));

        let dbg = classify_args(&mk(&["--debug", "--view", "tricorder"]));
        assert!(!dbg.skip_elevation);
        assert_eq!(dbg.forward_args, mk(&["--debug", "--view", "tricorder"]));
    }

    #[test]
    fn quote_windows_arg_follows_crt_rules() {
        assert_eq!(quote_windows_arg(OsStr::new("plain")), "plain");
        assert_eq!(quote_windows_arg(OsStr::new("")), "\"\"");
        assert_eq!(
            quote_windows_arg(OsStr::new(r"C:\My Folder\")),
            r#""C:\My Folder\\""#
        );
        assert_eq!(
            quote_windows_arg(OsStr::new(r#"say "hi""#)),
            r#""say \"hi\"""#
        );
        assert_eq!(quote_windows_arg(OsStr::new(r#"a\"b"#)), r#""a\\\"b""#);
    }
}
