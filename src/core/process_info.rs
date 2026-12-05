/// Cross-platform Process Info data model & quick lookup helpers.
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Lightweight process descriptor (kept compatible with existing public API).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID
    pub pid: u32,
    /// Process name (executable filename)
    pub name: String,
    /// Full process executable path (empty if inaccessible)
    pub path: String,
}

impl ProcessInfo {
    pub fn new(pid: u32, name: &str, path: &str) -> Self {
        Self {
            pid,
            name: name.to_string(),
            path: path.to_string(),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.pid != 0 && !self.name.is_empty()
    }

    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "pid": self.pid,
            "name": self.name,
            "path": self.path,
        })
    }
}

/// Enumerate all running processes cross-platform (Windows, Linux, macOS).
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let mut out = Vec::with_capacity(sys.processes().len());
    for (pid, proc_) in sys.processes() {
        let path = proc_
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(ProcessInfo::new(
            pid.as_u32(),
            &proc_.name().to_string_lossy(),
            &path,
        ));
    }
    out
}

/// Resolve process name for a single PID cross-platform.
pub fn resolve_process_name(pid: u32) -> String {
    if pid == 0 {
        return "System".to_string();
    }
    #[cfg(windows)]
    if pid == 4 {
        return "System".to_string();
    }
    let mut sys = System::new();
    let spid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[spid]),
        false,
        ProcessRefreshKind::nothing(),
    );
    sys.process(spid)
        .map(|p| p.name().to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("PID:{pid}"))
}

/// Resolve all distinct running executable paths matching a process name or path pattern.
pub fn resolve_matching_exe_paths(pattern: &str) -> Vec<String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Vec::new();
    }

    let direct = std::path::Path::new(trimmed);
    if direct.is_absolute() && direct.exists() {
        return vec![direct.to_string_lossy().into_owned()];
    }

    let pat_lower = trimmed.to_lowercase();
    let mut paths: Vec<String> = Vec::new();

    for p in enumerate_processes() {
        if p.path.is_empty() {
            continue;
        }
        let name_l = p.name.to_lowercase();
        let path_l = p.path.to_lowercase();
        if name_l == pat_lower || path_l == pat_lower || path_l.ends_with(&format!("\\{pat_lower}")) || path_l.ends_with(&format!("/{pat_lower}")) {
            if !paths.iter().any(|existing| existing.eq_ignore_ascii_case(&p.path)) {
                paths.push(p.path);
            }
        }
    }

    // Fallback: search PATH environment variable for exact executable filename
    if paths.is_empty() {
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(trimmed);
                if candidate.is_file() {
                    let s = candidate.to_string_lossy().into_owned();
                    if !paths.iter().any(|e| e.eq_ignore_ascii_case(&s)) {
                        paths.push(s);
                    }
                    break;
                }
            }
        }
    }

    paths
}
