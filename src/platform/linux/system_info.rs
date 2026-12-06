/// Linux (Ubuntu) TMOG System Telemetry & Process Control.
use crate::platform::{
    CoreKind, DriveSmartInfo, GpuMetric, InstalledApp, PowerStatus, ProcessPriority,
    ServiceAction, ServiceEntry, StartupEntry, UserSession,
};
use std::process::Command;

pub fn detect_core_topology(logical_count: usize) -> Vec<CoreKind> {
    let mut caps = Vec::with_capacity(logical_count);
    for i in 0..logical_count {
        let p = format!("/sys/devices/system/cpu/cpu{i}/cpu_capacity");
        let cap = std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        caps.push(cap);
    }
    let valid: Vec<u32> = caps.iter().copied().flatten().collect();
    if valid.is_empty() {
        return vec![CoreKind::Standard; logical_count];
    }
    let min_c = *valid.iter().min().unwrap_or(&0);
    let max_c = *valid.iter().max().unwrap_or(&0);
    if min_c == max_c {
        return vec![CoreKind::Standard; logical_count];
    }
    caps.into_iter()
        .map(|c| match c {
            Some(v) if v == max_c => CoreKind::Performance,
            Some(_) => CoreKind::Efficiency,
            None => CoreKind::Standard,
        })
        .collect()
}

pub fn sample_gpus() -> Vec<GpuMetric> {
    let mut gpus = Vec::new();

    // 1. NVIDIA via nvidia-smi (if present)
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                if cols.len() >= 5 {
                    let idx = gpus.len();
                    gpus.push(GpuMetric {
                        id: format!("nv-{idx}"),
                        index: idx,
                        name: cols[0].to_string(),
                        vendor: "NVIDIA".to_string(),
                        vram_used_bytes: cols[1].parse::<u64>().unwrap_or(0) * 1024 * 1024,
                        vram_total_bytes: cols[2].parse::<u64>().unwrap_or(0) * 1024 * 1024,
                        shared_used_bytes: 0,
                        shared_total_bytes: 0,
                        utilization_pct: cols[3].parse::<f32>().ok(),
                        engine_3d_pct: cols[3].parse::<f32>().ok(),
                        engine_copy_pct: None,
                        engine_video_pct: None,
                        engine_compute_pct: None,
                        temperature_c: cols[4].parse::<f32>().ok(),
                        luid_key: format!("nvidia-{idx}"),
                    });
                }
            }
        }
    }

    // 2. AMD / Intel DRM sysfs (`/sys/class/drm/card*/device/`)
    if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("card") || fname.contains('-') {
                continue;
            }
            let dev = ent.path().join("device");
            let vendor_hex = std::fs::read_to_string(dev.join("vendor"))
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            let vendor = match vendor_hex.as_str() {
                "0x1002" | "0x1022" => "AMD",
                "0x8086" => "Intel",
                "0x10de" => continue, // handled by nvidia-smi
                _ => continue,
            };
            let busy = std::fs::read_to_string(dev.join("gpu_busy_percent"))
                .ok()
                .and_then(|s| s.trim().parse::<f32>().ok());
            let vram_used = std::fs::read_to_string(dev.join("mem_info_vram_used"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let vram_total = std::fs::read_to_string(dev.join("mem_info_vram_total"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let temp = read_drm_hwmon_temp(&dev.join("hwmon"));
            let idx = gpus.len();
            gpus.push(GpuMetric {
                id: fname.clone(),
                index: idx,
                name: format!("{vendor} GPU ({fname})"),
                vendor: vendor.to_string(),
                vram_used_bytes: vram_used,
                vram_total_bytes: vram_total,
                shared_used_bytes: 0,
                shared_total_bytes: 0,
                utilization_pct: busy,
                engine_3d_pct: busy,
                engine_copy_pct: None,
                engine_video_pct: None,
                engine_compute_pct: None,
                temperature_c: temp,
                luid_key: fname,
            });
        }
    }

    gpus
}

fn read_drm_hwmon_temp(hwmon_dir: &std::path::Path) -> Option<f32> {
    let rd = std::fs::read_dir(hwmon_dir).ok()?;
    for ent in rd.flatten() {
        let p = ent.path().join("temp1_input");
        if let Ok(raw) = std::fs::read_to_string(p) {
            if let Ok(millic) = raw.trim().parse::<f32>() {
                return Some(millic / 1000.0);
            }
        }
    }
    None
}

pub fn sample_power_status() -> PowerStatus {
    let base = std::path::Path::new("/sys/class/power_supply");
    let Ok(rd) = std::fs::read_dir(base) else {
        return PowerStatus {
            status_label: "AC Power (no power_supply sysfs)".to_string(),
            ..Default::default()
        };
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
        if kind.trim().eq_ignore_ascii_case("Battery") {
            let cap = std::fs::read_to_string(p.join("capacity"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok());
            let status = std::fs::read_to_string(p.join("status"))
                .unwrap_or_else(|_| "Unknown".to_string())
                .trim()
                .to_string();
            let on_ac = Some(!status.eq_ignore_ascii_case("Discharging"));
            return PowerStatus {
                has_battery: true,
                on_ac_power: on_ac,
                battery_percent: cap,
                battery_life_secs: None,
                status_label: format!(
                    "{status}{}",
                    cap.map(|c| format!(" ({c}%)")).unwrap_or_default()
                ),
            };
        }
    }
    PowerStatus {
        has_battery: false,
        on_ac_power: Some(true),
        battery_percent: None,
        battery_life_secs: None,
        status_label: "AC Power (Desktop / No Battery)".to_string(),
    }
}

pub fn read_board_bios() -> (String, String) {
    let dmi = std::path::Path::new("/sys/devices/virtual/dmi/id");
    let vendor = std::fs::read_to_string(dmi.join("board_vendor")).unwrap_or_default();
    let name = std::fs::read_to_string(dmi.join("board_name")).unwrap_or_default();
    let bv = std::fs::read_to_string(dmi.join("bios_vendor")).unwrap_or_default();
    let bver = std::fs::read_to_string(dmi.join("bios_version")).unwrap_or_default();
    let board = format!("{} {}", vendor.trim(), name.trim()).trim().to_string();
    let bios = format!("{} {}", bv.trim(), bver.trim()).trim().to_string();
    (
        if board.is_empty() { "Unavailable".to_string() } else { board },
        if bios.is_empty() { "Unavailable".to_string() } else { bios },
    )
}

pub fn list_services() -> Vec<ServiceEntry> {
    let Ok(out) = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let unit = cols[0].to_string();
        let active = cols[2];
        let sub = cols[3];
        let desc = if cols.len() > 4 {
            cols[4..].join(" ")
        } else {
            String::new()
        };
        entries.push(ServiceEntry {
            display_name: unit.trim_end_matches(".service").to_string(),
            name: unit,
            running: active == "active" && sub == "running",
            status: format!("{active} ({sub})"),
            startup_type: "systemd".to_string(),
            pid: None,
            description: desc,
        });
    }
    entries
}

pub fn control_service(name: &str, action: ServiceAction) -> Result<String, String> {
    let verb = match action {
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "restart",
    };
    let out = Command::new("systemctl")
        .args([verb, name])
        .output()
        .map_err(|e| format!("Failed to run systemctl: {e}"))?;
    if out.status.success() {
        Ok(format!("systemctl {verb} {name} succeeded"))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn list_startup_apps() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    let mut dirs_to_scan = Vec::new();
    if let Some(cfg) = dirs::config_dir() {
        dirs_to_scan.push((cfg.join("autostart"), "User XDG Autostart", true));
    }
    dirs_to_scan.push((
        std::path::PathBuf::from("/etc/xdg/autostart"),
        "System XDG Autostart",
        false,
    ));

    for (dir, scope, can_toggle) in dirs_to_scan {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let mut name = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("app")
                .to_string();
            let mut exec = String::new();
            let mut hidden = false;
            let mut gnome_enabled = true;
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("Name=") {
                    name = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("Exec=") {
                    exec = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("Hidden=") {
                    hidden = v.trim().eq_ignore_ascii_case("true");
                } else if let Some(v) = line.strip_prefix("X-GNOME-Autostart-enabled=") {
                    gnome_enabled = !v.trim().eq_ignore_ascii_case("false");
                }
            }
            out.push(StartupEntry {
                id: p.display().to_string(),
                name,
                command: exec,
                location: p.display().to_string(),
                scope: scope.to_string(),
                enabled: !hidden && gnome_enabled,
                can_toggle,
            });
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

pub fn toggle_startup_app(entry: &StartupEntry, enable: bool) -> Result<String, String> {
    let path = std::path::Path::new(&entry.id);
    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = content
        .lines()
        .filter(|l| !l.starts_with("Hidden=") && !l.starts_with("X-GNOME-Autostart-enabled="))
        .map(String::from)
        .collect();
    lines.push(format!("Hidden={}", !enable));
    lines.push(format!("X-GNOME-Autostart-enabled={enable}"));
    std::fs::write(path, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    Ok(format!(
        "{} '{}'",
        if enable { "Enabled" } else { "Disabled" },
        entry.name
    ))
}

pub fn list_installed_apps() -> Vec<InstalledApp> {
    let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\t${Maintainer}\t${Installed-Size}\n"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 4 {
                return None;
            }
            Some(InstalledApp {
                name: cols[0].to_string(),
                version: cols[1].to_string(),
                publisher: cols[2].to_string(),
                install_date: String::new(),
                size_kb: cols[3].parse::<u64>().ok(),
                install_location: String::new(),
            })
        })
        .collect()
}

pub fn list_user_sessions() -> Vec<UserSession> {
    let Ok(out) = Command::new("who").output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 2 {
                return None;
            }
            Some(UserSession {
                username: cols[0].to_string(),
                domain: String::new(),
                session_id: i as u32,
                session_name: cols[1].to_string(),
                state: "Active".to_string(),
            })
        })
        .collect()
}

pub fn list_drive_smart() -> Vec<DriveSmartInfo> {
    let mut drives = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/block") else {
        return drives;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
            continue;
        }
        let dev = ent.path();
        let sectors = std::fs::read_to_string(dev.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let rotational = std::fs::read_to_string(dev.join("queue/rotational"))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(0);
        let model = std::fs::read_to_string(dev.join("device/model"))
            .unwrap_or_else(|_| name.clone())
            .trim()
            .to_string();
        let serial = std::fs::read_to_string(dev.join("device/serial"))
            .unwrap_or_else(|_| "—".to_string())
            .trim()
            .to_string();
        let dev_path = format!("/dev/{name}");

        let (health, temp, hours, note) = query_smartctl(&dev_path);
        drives.push(DriveSmartInfo {
            device_id: dev_path,
            model,
            serial,
            interface_type: if name.starts_with("nvme") { "NVMe" } else { "SATA/Block" }.to_string(),
            media_type: if rotational == 0 { "SSD" } else { "HDD" }.to_string(),
            size_bytes: sectors * 512,
            health_status: health,
            temperature_c: temp,
            wear_pct: None,
            power_on_hours: hours,
            read_errors: None,
            write_errors: None,
            smart_note: note,
        });
    }
    drives
}

fn query_smartctl(dev: &str) -> (String, Option<f32>, Option<u64>, String) {
    let Ok(out) = Command::new("smartctl").args(["-j", "-H", "-A", dev]).output() else {
        return (
            "Unknown".to_string(),
            None,
            None,
            "Install `smartmontools` for SMART data".to_string(),
        );
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return (
            "Unknown".to_string(),
            None,
            None,
            "Root privileges required for smartctl".to_string(),
        );
    };
    let passed = v["smart_status"]["passed"].as_bool();
    let health = match passed {
        Some(true) => "Healthy".to_string(),
        Some(false) => "FAILING".to_string(),
        None => "Unknown".to_string(),
    };
    let temp = v["temperature"]["current"].as_f64().map(|t| t as f32);
    let hours = v["power_on_time"]["hours"].as_u64();
    let note = if passed.is_some() {
        "smartctl active".to_string()
    } else {
        "Run as root for full SMART data".to_string()
    };
    (health, temp, hours, note)
}

pub fn terminate_process(pid: u32, force: bool) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("Refusing to signal init or RustyTrace itself".to_string());
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("Refusing to suspend init or RustyTrace itself".to_string());
    }
    let sig = if suspend { libc::SIGSTOP } else { libc::SIGCONT };
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn set_process_priority(pid: u32, priority: ProcessPriority) -> Result<(), String> {
    let nice = match priority {
        ProcessPriority::Idle => 19,
        ProcessPriority::BelowNormal => 10,
        ProcessPriority::Normal => 0,
        ProcessPriority::AboveNormal => -5,
        ProcessPriority::High => -10,
        ProcessPriority::Realtime => -20,
    };
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn get_process_priority(pid: u32) -> Option<ProcessPriority> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1;
    let nice: i32 = after.split_whitespace().nth(16)?.parse().ok()?;
    Some(match nice {
        15..=20 => ProcessPriority::Idle,
        5..=14 => ProcessPriority::BelowNormal,
        -2..=4 => ProcessPriority::Normal,
        -8..=-3 => ProcessPriority::AboveNormal,
        -15..=-9 => ProcessPriority::High,
        _ => ProcessPriority::Realtime,
    })
}

pub fn get_process_affinity(pid: u32) -> Option<(u64, u64)> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::sched_getaffinity(
            pid as libc::pid_t,
            std::mem::size_of::<libc::cpu_set_t>(),
            &mut set,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut proc_mask = 0u64;
    for cpu in 0..64usize {
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            proc_mask |= 1u64 << cpu;
        }
    }
    let mut sys_mask = 0u64;
    if let Ok(raw) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        for cpu in crate::tricorder::telemetry::parse_sysfs_cpu_list(&raw) {
            if cpu < 64 {
                sys_mask |= 1u64 << cpu;
            }
        }
    }
    if sys_mask == 0 {
        let n = std::thread::available_parallelism()
            .map(|x| x.get())
            .unwrap_or(1)
            .clamp(1, 64);
        sys_mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
    }
    Some((proc_mask & sys_mask, sys_mask))
}

pub fn set_process_affinity(pid: u32, mask: u64) -> Result<(), String> {
    if pid == 0 {
        return Err("Cannot alter affinity of kernel PID 0".to_string());
    }
    if mask == 0 {
        return Err("Affinity mask must include at least one CPU core".to_string());
    }
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_ZERO(&mut set) };
    for cpu in 0..64usize {
        if (mask & (1u64 << cpu)) != 0 {
            unsafe { libc::CPU_SET(cpu, &mut set) };
        }
    }
    let rc = unsafe {
        libc::sched_setaffinity(
            pid as libc::pid_t,
            std::mem::size_of::<libc::cpu_set_t>(),
            &set,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "sched_setaffinity({pid}) failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}
