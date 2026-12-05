/// macOS TMOG System Telemetry & Process Control (Prio 4).
use crate::platform::{
    CoreKind, DriveSmartInfo, GpuMetric, InstalledApp, PowerStatus, ProcessPriority,
    ServiceAction, ServiceEntry, StartupEntry, UserSession,
};
use std::process::Command;

pub fn detect_core_topology(logical_count: usize) -> Vec<CoreKind> {
    let p_cores = sysctl_u32("hw.perflevel0.logicalcpu");
    let e_cores = sysctl_u32("hw.perflevel1.logicalcpu");
    if let (Some(p), Some(e)) = (p_cores, e_cores) {
        if p > 0 && e > 0 {
            let mut out = Vec::with_capacity(logical_count);
            for i in 0..logical_count {
                out.push(if i < p as usize {
                    CoreKind::Performance
                } else {
                    CoreKind::Efficiency
                });
            }
            return out;
        }
    }
    vec![CoreKind::Standard; logical_count]
}

fn sysctl_u32(key: &str) -> Option<u32> {
    let out = Command::new("sysctl").args(["-n", key]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

pub fn sample_gpus() -> Vec<GpuMetric> {
    let Ok(out) = Command::new("system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output()
    else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    let Some(arr) = v["SPDisplaysDataType"].as_array() else {
        return Vec::new();
    };
    arr.iter()
        .enumerate()
        .map(|(i, item)| GpuMetric {
            id: format!("mac-gpu-{i}"),
            index: i,
            name: item["sppci_model"]
                .as_str()
                .unwrap_or("Apple / PCI GPU")
                .to_string(),
            vendor: item["spdisplays_vendor"]
                .as_str()
                .unwrap_or("Apple")
                .to_string(),
            vram_used_bytes: 0,
            vram_total_bytes: 0,
            shared_used_bytes: 0,
            shared_total_bytes: 0,
            utilization_pct: None,
            engine_3d_pct: None,
            engine_copy_pct: None,
            engine_video_pct: None,
            engine_compute_pct: None,
            temperature_c: None,
            luid_key: format!("mac-{i}"),
        })
        .collect()
}

pub fn sample_power_status() -> PowerStatus {
    let Ok(out) = Command::new("pmset").args(["-g", "batt"]).output() else {
        return PowerStatus {
            status_label: "Unavailable".to_string(),
            ..Default::default()
        };
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let on_ac = text.contains("AC Power");
    let has_batt = text.contains("InternalBattery");
    PowerStatus {
        has_battery: has_batt,
        on_ac_power: Some(on_ac),
        battery_percent: None,
        battery_life_secs: None,
        status_label: if on_ac { "AC Power" } else { "Battery" }.to_string(),
    }
}

pub fn read_board_bios() -> (String, String) {
    let model = Command::new("sysctl")
        .args(["-n", "hw.model"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "Mac".to_string());
    (model, "Apple Firmware".to_string())
}

pub fn list_services() -> Vec<ServiceEntry> {
    let Ok(out) = Command::new("launchctl").arg("list").output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 3 {
                return None;
            }
            let pid = cols[0].parse::<u32>().ok();
            Some(ServiceEntry {
                name: cols[2].to_string(),
                display_name: cols[2].to_string(),
                running: pid.is_some(),
                status: if pid.is_some() { "Running" } else { "Loaded" }.to_string(),
                startup_type: "launchd".to_string(),
                pid,
                description: String::new(),
            })
        })
        .collect()
}

pub fn control_service(name: &str, action: ServiceAction) -> Result<String, String> {
    let verb = match action {
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "kickstart",
    };
    let out = Command::new("launchctl")
        .args([verb, name])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(format!("launchctl {verb} {name} succeeded"))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn list_startup_apps() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    if let Some(home) = dirs::home_dir() {
        let dir = home.join("Library/LaunchAgents");
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("plist") {
                    out.push(StartupEntry {
                        id: p.display().to_string(),
                        name: p
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("agent")
                            .to_string(),
                        command: p.display().to_string(),
                        location: dir.display().to_string(),
                        scope: "User LaunchAgents".to_string(),
                        enabled: true,
                        can_toggle: false,
                    });
                }
            }
        }
    }
    out
}

pub fn toggle_startup_app(_entry: &StartupEntry, _enable: bool) -> Result<String, String> {
    Err("Toggle LaunchAgents via `launchctl bootstrap/bootout` on macOS".to_string())
}

pub fn list_installed_apps() -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/Applications") {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) == Some("app") {
                apps.push(InstalledApp {
                    name: p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("App")
                        .to_string(),
                    version: String::new(),
                    publisher: String::new(),
                    install_date: String::new(),
                    size_kb: None,
                    install_location: p.display().to_string(),
                });
            }
        }
    }
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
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
            (cols.len() >= 2).then(|| UserSession {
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
    Vec::new()
}

pub fn terminate_process(pid: u32, force: bool) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("Refusing to signal launchd or RustyTrace itself".to_string());
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("Refusing to suspend launchd or RustyTrace itself".to_string());
    }
    let sig = if suspend { libc::SIGSTOP } else { libc::SIGCONT };
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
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
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn get_process_priority(_pid: u32) -> Option<ProcessPriority> {
    None
}
