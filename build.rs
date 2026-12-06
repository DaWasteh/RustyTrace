/// Build script — embeds the optional Windows application icon (no manifest embedded to
/// avoid SxS issues; UAC elevation is handled at runtime via `ShellExecuteW("runas")`).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rustytrace.ico");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => return,
    };
    let ico_path = manifest_dir.join("assets").join("rustytrace.ico");
    if !ico_path.is_file() {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        return;
    };
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => return,
    };

    let rc_file = out_dir.join("rustytrace_icon.rc");
    let res_file = out_dir.join("rustytrace_icon.res");
    let ico_rc_path = ico_path.to_string_lossy().replace('\\', "/");
    if std::fs::write(&rc_file, format!("1 ICON \"{ico_rc_path}\"\r\n")).is_err() {
        return;
    }

    let ok = std::process::Command::new(rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status()
        .is_ok_and(|s| s.success());

    if ok && res_file.is_file() {
        println!("cargo:rustc-link-arg-bin=rustytrace={}", res_file.display());
        println!(
            "cargo:rustc-link-arg-bin=rustytrace-launcher={}",
            res_file.display()
        );
    }
}

fn find_rc_exe() -> Option<std::path::PathBuf> {
    if std::process::Command::new("rc.exe")
        .arg("/?")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
    {
        return Some(std::path::PathBuf::from("rc.exe"));
    }

    let arch_dir = match std::env::var("CARGO_CFG_TARGET_ARCH")
        .unwrap_or_default()
        .as_str()
    {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };

    let kits_root = std::path::Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<std::path::PathBuf> = std::fs::read_dir(kits_root)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for ver in versions.into_iter().rev() {
        let cand = ver.join(arch_dir).join("rc.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
