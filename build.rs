/// Build script — embeds the Windows application icon (`assets/rustytrace.ico`) and
/// `VS_VERSION_INFO` version metadata into both `rustytrace.exe` and `rustytrace-launcher.exe`.
/// (No manifest is embedded to avoid SxS conflicts; UAC elevation uses `ShellExecuteW("runas")`.)
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rustytrace.ico");
    println!("cargo:rerun-if-changed=Cargo.toml");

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
        println!("cargo:warning=assets/rustytrace.ico not found; Windows icon will not be embedded");
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; Windows icon and version info will not be embedded");
        return;
    };
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => return,
    };

    let major: u16 = std::env::var("CARGO_PKG_VERSION_MAJOR")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let minor: u16 = std::env::var("CARGO_PKG_VERSION_MINOR")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let patch: u16 = std::env::var("CARGO_PKG_VERSION_PATCH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let ver_str = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| format!("{major}.{minor}.{patch}"));
    let ico_rc_path = ico_path.to_string_lossy().replace('\\', "/");

    for (bin_name, file_desc, orig_name) in [
        ("rustytrace", "RustyTrace - Network & System Monitor", "rustytrace.exe"),
        ("rustytrace-launcher", "RustyTrace Launcher", "RustyTrace.exe"),
    ] {
        let rc_file = out_dir.join(format!("{bin_name}_res.rc"));
        let res_file = out_dir.join(format!("{bin_name}_res.res"));
        let rc_content = format!(
            "1 ICON \"{ico_rc_path}\"\r\n\
             1 VERSIONINFO\r\n\
             FILEVERSION {major},{minor},{patch},0\r\n\
             PRODUCTVERSION {major},{minor},{patch},0\r\n\
             FILEFLAGSMASK 0x3fL\r\n\
             FILEFLAGS 0x0L\r\n\
             FILEOS 0x40004L\r\n\
             FILETYPE 0x1L\r\n\
             FILESUBTYPE 0x0L\r\n\
             BEGIN\r\n\
                 BLOCK \"StringFileInfo\"\r\n\
                 BEGIN\r\n\
                     BLOCK \"040904B0\"\r\n\
                     BEGIN\r\n\
                         VALUE \"CompanyName\", \"DaWasteh\\0\"\r\n\
                         VALUE \"FileDescription\", \"{file_desc}\\0\"\r\n\
                         VALUE \"FileVersion\", \"{ver_str}.0\\0\"\r\n\
                         VALUE \"InternalName\", \"{bin_name}\\0\"\r\n\
                         VALUE \"LegalCopyright\", \"Copyright (c) 2026 DaWasteh (MIT License)\\0\"\r\n\
                         VALUE \"OriginalFilename\", \"{orig_name}\\0\"\r\n\
                         VALUE \"ProductName\", \"RustyTrace\\0\"\r\n\
                         VALUE \"ProductVersion\", \"{ver_str}\\0\"\r\n\
                     END\r\n\
                 END\r\n\
                 BLOCK \"VarFileInfo\"\r\n\
                 BEGIN\r\n\
                     VALUE \"Translation\", 0x0409, 1200\r\n\
                 END\r\n\
             END\r\n"
        );
        if std::fs::write(&rc_file, rc_content).is_err() {
            continue;
        }
        let ok = std::process::Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_file)
            .arg(&rc_file)
            .status()
            .is_ok_and(|s| s.success());
        if ok && res_file.is_file() {
            println!("cargo:rustc-link-arg-bin={bin_name}={}", res_file.display());
        } else {
            println!("cargo:warning=rc.exe failed to compile resource for {bin_name}");
        }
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
