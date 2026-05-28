/// Process Info - Process Data Model
///
/// Represents process information for network monitoring.
/// Uses structs with serde for type safety and serialization.

use serde::{Deserialize, Serialize};

/// Process information for network monitoring
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID
    pub pid: u32,
    /// Process name (executable filename)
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
        self.pid != 0 && !self.name.is_empty()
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

/// Enumerate running processes on Windows with full path resolution
#[cfg(windows)]
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::LibraryLoader::GetModuleFileNameExW;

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
                // Extract process name
                let name_end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);

                // Try to resolve the full process path
                let path = resolve_process_path(entry.th32ProcessID);

                processes.push(ProcessInfo::new(
                    entry.th32ProcessID,
                    &name,
                    &path,
                ));

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
    }

    processes
}

/// Resolve the full path of a process using QueryFullProcessImageNameW
#[cfg(windows)]
fn resolve_process_path(pid: u32) -> String {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::LibraryLoader::GetModuleFileNameExW;

    unsafe {
        // OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION is sufficient
        // and works for processes owned by other users
        let process_handle = match OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) {
            Ok(h) => h,
            Err(_) => return String::new(),
        };

        if process_handle.is_invalid() {
            return String::new();
        }

        // Buffer for the path (MAX_PATH = 260)
        let mut buffer = [0u16; 260];
        let mut size = buffer.len() as u32;

        let result = GetModuleFileNameExW(
            process_handle,
            None, // HModule - NULL = process main module
            &mut buffer,
            &mut size,
        );

        let _ = process_handle; // Close handle (RAII drop)

        if result.is_ok() && size > 0 {
            String::from_utf16_lossy(&buffer[..size as usize])
        } else {
            String::new()
        }
    }
}

#[cfg(not(windows))]
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    tracing::warn!("Process enumeration is only available on Windows");
    Vec::new()
}
