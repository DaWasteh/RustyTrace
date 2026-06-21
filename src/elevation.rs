/// Auto-elevation helper — relaunches self with admin rights via UAC
///
/// Uses PowerShell's Start-Process -Verb RunAs to trigger the UAC prompt.
/// This is the most reliable cross-version approach.

pub fn elevate(args: &[&str]) -> std::io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let exe_path_str = exe_path.to_string_lossy().replace("'", "''");

    // Build PowerShell command
    let mut ps_args = String::from("-NoProfile -WindowStyle Hidden -Command \"");
    ps_args.push_str("Start-Process '");
    ps_args.push_str(&exe_path_str);
    ps_args.push_str("' -Verb RunAs");

    if !args.is_empty() {
        ps_args.push_str(" -ArgumentList '");
        for (i, arg) in args.iter().enumerate() {
            if i > 0 {
                ps_args.push(',');
            }
            ps_args.push_str(&arg.replace("'", "''"));
        }
        ps_args.push('\'');
    }

    ps_args.push_str("\"\n");

    std::process::Command::new("powershell.exe")
        .args(&["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_args])
        .spawn()?;

    Ok(())
}

#[cfg(not(windows))]
pub fn elevate(_args: &[&str]) -> std::io::Result<()> {
    eprintln!("ERROR: Auto-elevation is only supported on Windows");
    std::process::exit(1);
}
