/// Process Info - Process Data Model
///
/// Represents process information for network monitoring.
/// Uses structs with serde for type safety and serialization.
///
/// Based on the original Python ProcessInfo dataclass.

use serde::{Serialize, Deserialize};

/// Process information for network monitoring
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID
    pub pid: u32,
    /// Process name
    pub name: String,
    /// Full process path
    pub path: String,
}

impl ProcessInfo {
    /// Create a new ProcessInfo instance
    pub fn new(pid: u32, name: &str, path: &str) -> Self {
        Self {
            pid,
            name: name.to_string(),
            path: path.to_string(),
        }
    }

    /// Check if process info is valid
    pub fn is_valid(&self) -> bool {
        self.pid != 0 && !self.path.is_empty()
    }

    /// Convert to dictionary (for JSON serialization)
    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "pid": self.pid,
            "name": self.name,
            "path": self.path,
        })
    }
}

/// Enumerate running processes on Windows
#[cfg(windows)]
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Networking::WinSock::closesocket;

    let mut processes = Vec::new();

    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to create process snapshot: {}", e);
                return processes;
            }
        };

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                // Find null terminator in the wide string
                let name_end = entry.szExeName.iter().position(|&c| c == 0)
                    .unwrap_or(entry.szExeName.len());
                let name = String::from_utf16_lossy(&entry.szExeName[..name_end]);

                processes.push(ProcessInfo::new(
                    entry.th32ProcessID,
                    &name,
                    "", // Path requires additional API call (OpenProcess + QueryFullProcessImageName)
                ));

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
    }

    processes
}

#[cfg(not(windows))]
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    tracing::warn!("Process enumeration is only available on Windows");
    Vec::new()
}
