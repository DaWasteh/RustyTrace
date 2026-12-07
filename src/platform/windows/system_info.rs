/// Windows Native TMOG System Telemetry & Control
///
/// - Multi-GPU enumeration via DXGI (`IDXGIAdapter1` + `IDXGIAdapter3::QueryVideoMemoryInfo`)
///   paired with live PDH `\GPU Engine(*)\Utilization Percentage` per LUID (works on AMD, NVIDIA, Intel!)
/// - Hybrid CPU P-Core / E-Core topology via `GetSystemCpuSetInformation`
/// - Windows SCM Services list & Start / Stop / Restart
/// - Registry Startup Apps (`Run` + official `StartupApproved` non-destructive enable/disable!)
/// - Registry Installed Apps (`Uninstall` 64-bit, WOW6432Node, HKCU)
/// - Active User Sessions via WTS (`WTSEnumerateSessionsW`)
/// - AC / Battery Power Status via `GetSystemPowerStatus`
/// - Motherboard & BIOS via Registry (`HARDWARE\DESCRIPTION\System\BIOS`)
/// - Drive SMART / NVMe Health via hidden PowerShell `Get-PhysicalDisk` / `Get-StorageReliabilityCounter`
/// - Process Control: Terminate, Suspend/Resume (`ntdll!NtSuspendProcess`), Priority (`SetPriorityClass`)
use crate::platform::{
    CoreKind, DriveSmartInfo, GpuMetric, InstalledApp, PhysicalDiskPerf, PowerStatus,
    ProcessPriority, ServiceAction, ServiceEntry, StartupEntry, SystemPerfCounters, UserSession,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::sync::{LazyLock, Mutex};
use windows::core::{Interface, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE};
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Performance::*;
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Registry::*;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::{
    GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
};
use windows::Win32::System::Threading::*;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

// ── CPU P-Core / E-Core Topology ────────────────────────────────────────────

pub fn detect_core_topology(logical_count: usize) -> Vec<CoreKind> {
    detect_core_topology_with_physical(logical_count, "").0
}

/// Detect per-logical-core topology (multi-group aware, ignores homogeneous AMD CPUs)
/// AND return exact **physical** `(p_core_count, e_core_count)` by deduplicating `(Group, CoreIndex)`.
pub fn detect_core_topology_with_physical(
    logical_count: usize,
    cpu_brand: &str,
) -> (Vec<CoreKind>, usize, usize) {
    let mut result = vec![CoreKind::Standard; logical_count];
    if cpu_brand.to_ascii_lowercase().contains("amd") {
        // Guard against Zen CPUs without true hybrid P/E architectures exposing varying scheduler scores
        return (result, 0, 0);
    }
    let mut needed = 0u32;
    unsafe {
        let _ = GetSystemCpuSetInformation(None, 0, &mut needed, None, Some(0));
    }
    if needed == 0 {
        return (result, 0, 0);
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words.max(1)];
    let ok = unsafe {
        GetSystemCpuSetInformation(
            Some(buf.as_mut_ptr() as *mut SYSTEM_CPU_SET_INFORMATION),
            needed,
            &mut needed,
            None,
            Some(0),
        )
        .as_bool()
    };
    if !ok {
        return (result, 0, 0);
    }

    // Tuple: (group, logical_idx_in_group, core_idx_in_group, efficiency_class)
    let mut entries: Vec<(u16, usize, u8, u8)> = Vec::new();
    let mut group_max_idx: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    let raw = buf.as_ptr() as *const u8;
    let total = (needed as usize).min(buf.len() * std::mem::size_of::<u64>());
    let min_sz = std::mem::size_of::<SYSTEM_CPU_SET_INFORMATION>();
    let mut offset = 0usize;
    while offset + 8 <= total {
        let info = unsafe { &*(raw.add(offset) as *const SYSTEM_CPU_SET_INFORMATION) };
        let rec_size = info.Size as usize;
        if rec_size < 8 || offset.saturating_add(rec_size) > total {
            break;
        }
        // CpuSetInformation == 0
        if info.Type.0 == 0 && rec_size >= min_sz {
            let cs = unsafe { &info.Anonymous.CpuSet };
            let grp = cs.Group;
            let lidx = cs.LogicalProcessorIndex as usize;
            let e = group_max_idx.entry(grp).or_insert(0);
            *e = (*e).max(lidx + 1);
            entries.push((grp, lidx, cs.CoreIndex, cs.EfficiencyClass));
        }
        offset += rec_size;
    }

    if entries.is_empty() {
        return (result, 0, 0);
    }
    let min_eff = entries.iter().map(|t| t.3).min().unwrap_or(0);
    let max_eff = entries.iter().map(|t| t.3).max().unwrap_or(0);
    if min_eff == max_eff {
        return (result, 0, 0); // Homogeneous CPU (all Standard cores)
    }

    // Build deterministic per-group linear offsets for >64-thread multi-group CPUs
    let mut group_offsets: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
    let mut running = 0usize;
    for (grp, count) in group_max_idx {
        group_offsets.insert(grp, running);
        running += count;
    }

    let mut p_phys: std::collections::HashSet<(u16, u8)> = std::collections::HashSet::new();
    let mut e_phys: std::collections::HashSet<(u16, u8)> = std::collections::HashSet::new();
    for (grp, lidx, cidx, eff) in entries {
        let global_idx = group_offsets.get(&grp).copied().unwrap_or(0) + lidx;
        let kind = if eff == max_eff {
            p_phys.insert((grp, cidx));
            CoreKind::Performance
        } else {
            e_phys.insert((grp, cidx));
            CoreKind::Efficiency
        };
        if global_idx < logical_count {
            result[global_idx] = kind;
        }
    }
    (result, p_phys.len(), e_phys.len())
}

// ── Multi-GPU Telemetry (DXGI + PDH GPU Engine Counters) ────────────────────

#[derive(Default, Clone)]
struct GpuEngineStats {
    max_any: f32,
    eng_3d: f32,
    eng_copy: f32,
    eng_video: f32,
    eng_compute: f32,
    vram_dedicated_used: Option<u64>,
    vram_shared_used: Option<u64>,
}

struct GpuPdhState {
    query: isize,
    eng_counter: isize,
    ded_mem_counter: Option<isize>,
    shr_mem_counter: Option<isize>,
    primed: bool,
}

static GPU_PDH: LazyLock<Mutex<Option<GpuPdhState>>> = LazyLock::new(|| Mutex::new(None));

fn extract_luid_key(inst: &str) -> Option<String> {
    let luid_pos = inst.find("luid_")?;
    let rest = &inst[luid_pos + 5..];
    let mut it = rest.split('_');
    let p0 = it.next()?;
    let p1 = it.next()?;
    Some(format!("{p0}_{p1}"))
}

fn read_pdh_double_array(counter: PDH_HCOUNTER) -> Vec<(String, f64)> {
    const PDH_MORE_DATA: u32 = 0x8000_07D2;
    let mut buf_size = 0u32;
    let mut item_count = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        let rc = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W)
                },
            )
        };
        if rc == 0 {
            ok = !buf.is_empty() && item_count > 0;
            break;
        }
        if rc == PDH_MORE_DATA && buf_size > 0 {
            let words = (buf_size as usize).div_ceil(std::mem::size_of::<u64>());
            buf.resize(words, 0);
            continue;
        }
        return Vec::new();
    }
    if !ok {
        return Vec::new();
    }
    let item_sz = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let max_items = (buf.len() * std::mem::size_of::<u64>()) / item_sz.max(1);
    let safe_count = (item_count as usize).min(max_items);
    let items = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W,
            safe_count,
        )
    };
    let mut res = Vec::with_capacity(items.len());
    for item in items {
        // Accept both PDH_CSTATUS_VALID_DATA (0) and PDH_CSTATUS_NEW_DATA (1).
        if (item.FmtValue.CStatus != 0 && item.FmtValue.CStatus != 1) || item.szName.0.is_null() {
            continue;
        }
        let val = unsafe { item.FmtValue.Anonymous.doubleValue };
        if !val.is_finite() || val < 0.0 {
            continue;
        }
        let inst = unsafe { item.szName.to_string().unwrap_or_default() }.to_lowercase();
        res.push((inst, val));
    }
    res
}

fn sample_gpu_pdh_utilization() -> HashMap<String, GpuEngineStats> {
    let mut out: HashMap<String, GpuEngineStats> = HashMap::new();
    let Ok(mut guard) = GPU_PDH.lock() else {
        return out;
    };

    if guard.is_none() {
        let mut query = PDH_HQUERY(std::ptr::null_mut());
        if unsafe { PdhOpenQueryW(None, 0, &mut query) } != 0 {
            return out;
        }
        let eng_w = to_wide_null(r"\GPU Engine(*)\Utilization Percentage");
        let mut eng_counter = PDH_HCOUNTER(std::ptr::null_mut());
        if unsafe { PdhAddEnglishCounterW(query, PCWSTR(eng_w.as_ptr()), 0, &mut eng_counter) } != 0
        {
            unsafe {
                let _ = PdhCloseQuery(query);
            }
            return out;
        }

        let ded_w = to_wide_null(r"\GPU Adapter Memory(*)\Dedicated Usage");
        let mut ded_c = PDH_HCOUNTER(std::ptr::null_mut());
        let ded_mem_counter =
            (unsafe { PdhAddEnglishCounterW(query, PCWSTR(ded_w.as_ptr()), 0, &mut ded_c) } == 0)
                .then_some(ded_c.0 as isize);

        let shr_w = to_wide_null(r"\GPU Adapter Memory(*)\Shared Usage");
        let mut shr_c = PDH_HCOUNTER(std::ptr::null_mut());
        let shr_mem_counter =
            (unsafe { PdhAddEnglishCounterW(query, PCWSTR(shr_w.as_ptr()), 0, &mut shr_c) } == 0)
                .then_some(shr_c.0 as isize);

        unsafe {
            let _ = PdhCollectQueryData(query);
        }
        *guard = Some(GpuPdhState {
            query: query.0 as isize,
            eng_counter: eng_counter.0 as isize,
            ded_mem_counter,
            shr_mem_counter,
            primed: true,
        });
        return out; // First sample primes delta counters
    }

    let Some(st) = guard.as_mut() else {
        return out;
    };
    let query = PDH_HQUERY(st.query as *mut _);
    let eng_counter = PDH_HCOUNTER(st.eng_counter as *mut _);

    if unsafe { PdhCollectQueryData(query) } != 0 || !st.primed {
        return out;
    }

    // Engine utilization per LUID (`pid_1234_luid_0x00000000_0x00012345_phys_0_eng_0_engtype_3D`)
    // Aggregate per `(luid_key, eng_id, category)` first so multi-process load sums within an engine,
    // then take the MAX across distinct engine instances (e.g. Copy0 vs Copy1 never double-count!).
    let mut per_engine: HashMap<(String, String, u8), f32> = HashMap::new();
    for (inst, val_d) in read_pdh_double_array(eng_counter) {
        let Some(luid_key) = extract_luid_key(&inst) else {
            continue;
        };
        let val = (val_d as f32).max(0.0);
        let eng_type = inst.split("engtype_").nth(1).unwrap_or("");
        let eng_id = inst
            .split("_eng_")
            .nth(1)
            .and_then(|s| s.split('_').next())
            .unwrap_or("0")
            .to_string();
        let cat = if eng_type.starts_with("3d") {
            0u8
        } else if eng_type.contains("copy") {
            1u8
        } else if eng_type.contains("video")
            || eng_type.contains("codec")
            || eng_type.contains("encode")
            || eng_type.contains("decode")
            || eng_type.contains("vcn")
            || eng_type.contains("nvenc")
            || eng_type.contains("nvdec")
        {
            2u8
        } else if eng_type.contains("compute") || eng_type.contains("cuda") {
            3u8
        } else {
            4u8
        };
        let slot = per_engine.entry((luid_key, eng_id, cat)).or_insert(0.0);
        *slot = (*slot + val).min(100.0);
    }
    for ((luid_key, _eng_id, cat), val) in per_engine {
        let entry = out.entry(luid_key).or_default();
        match cat {
            0 => entry.eng_3d = entry.eng_3d.max(val),
            1 => entry.eng_copy = entry.eng_copy.max(val),
            2 => entry.eng_video = entry.eng_video.max(val),
            3 => entry.eng_compute = entry.eng_compute.max(val),
            _ => {}
        }
        entry.max_any = entry.max_any.max(val).min(100.0);
    }

    // System-wide dedicated VRAM usage per LUID
    if let Some(dc) = st.ded_mem_counter {
        for (inst, val_d) in read_pdh_double_array(PDH_HCOUNTER(dc as *mut _)) {
            if let Some(luid_key) = extract_luid_key(&inst) {
                let entry = out.entry(luid_key).or_default();
                let bytes = val_d as u64;
                entry.vram_dedicated_used =
                    Some(entry.vram_dedicated_used.unwrap_or(0).max(bytes));
            }
        }
    }

    // System-wide shared GPU memory usage per LUID
    if let Some(sc) = st.shr_mem_counter {
        for (inst, val_d) in read_pdh_double_array(PDH_HCOUNTER(sc as *mut _)) {
            if let Some(luid_key) = extract_luid_key(&inst) {
                let entry = out.entry(luid_key).or_default();
                let bytes = val_d as u64;
                entry.vram_shared_used = Some(entry.vram_shared_used.unwrap_or(0).max(bytes));
            }
        }
    }

    out
}

fn pci_vendor_name(vendor_id: u32) -> &'static str {
    match vendor_id {
        0x1002 | 0x1022 => "AMD",
        0x10DE => "NVIDIA",
        0x8086 => "Intel",
        0x1414 => "Microsoft",
        0x5143 => "Qualcomm",
        _ => "Unknown",
    }
}

pub fn sample_gpus() -> Vec<GpuMetric> {
    let pdh_map = sample_gpu_pdh_utilization();
    let mut gpus = Vec::new();
    let mut seen_luids = std::collections::HashSet::new();

    let factory: IDXGIFactory1 = match unsafe { CreateDXGIFactory1() } {
        Ok(f) => f,
        Err(_) => return gpus,
    };

    let mut idx = 0u32;
    loop {
        let adapter: IDXGIAdapter1 = match unsafe { factory.EnumAdapters1(idx) } {
            Ok(a) => a,
            Err(_) => break,
        };
        idx += 1;

        let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
            continue;
        };
        // Skip Microsoft Basic Render Driver (software adapter)
        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
            continue;
        }
        let luid_key = format!(
            "0x{:08x}_0x{:08x}",
            desc.AdapterLuid.HighPart as u32, desc.AdapterLuid.LowPart
        );
        if !seen_luids.insert(luid_key.clone()) {
            continue;
        }

        let name = wide_slice_to_string(&desc.Description);
        let vendor = pci_vendor_name(desc.VendorId).to_string();
        let mut vram_used = 0u64;
        let mut shared_used = 0u64;
        let vram_total = desc.DedicatedVideoMemory as u64;
        let shared_total = desc.SharedSystemMemory as u64;

        if let Ok(adapter3) = adapter.cast::<IDXGIAdapter3>() {
            let mut local_info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            if unsafe {
                adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut local_info)
            }
            .is_ok()
            {
                vram_used = local_info.CurrentUsage;
            }
            let mut shared_info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            if unsafe {
                adapter3.QueryVideoMemoryInfo(
                    0,
                    DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL,
                    &mut shared_info,
                )
            }
            .is_ok()
            {
                shared_used = shared_info.CurrentUsage;
            }
        }

        let pdh = pdh_map.get(&luid_key);
        if let Some(ded) = pdh.and_then(|p| p.vram_dedicated_used) {
            vram_used = ded;
        }
        if let Some(shr) = pdh.and_then(|p| p.vram_shared_used) {
            shared_used = shr;
        }
        let gpu_idx = gpus.len();
        gpus.push(GpuMetric {
            id: format!("gpu-{gpu_idx}"),
            index: gpu_idx,
            name,
            vendor,
            vram_used_bytes: vram_used,
            vram_total_bytes: vram_total,
            shared_used_bytes: shared_used,
            shared_total_bytes: shared_total,
            utilization_pct: pdh.map(|p| p.max_any),
            engine_3d_pct: pdh.map(|p| p.eng_3d),
            engine_copy_pct: pdh.map(|p| p.eng_copy),
            engine_video_pct: pdh.map(|p| p.eng_video),
            engine_compute_pct: pdh.map(|p| p.eng_compute),
            temperature_c: None, // Honesty: DXGI/PDH does not expose GPU die temp without vendor SDK
            luid_key,
        });
    }

    gpus
}

// ── Power Status ────────────────────────────────────────────────────────────

pub fn sample_power_status() -> PowerStatus {
    let mut sps = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut sps) }.is_err() {
        return PowerStatus {
            status_label: "Unavailable".to_string(),
            ..Default::default()
        };
    }
    let has_battery = (sps.BatteryFlag & 128) == 0 && sps.BatteryFlag != 255;
    let on_ac = match sps.ACLineStatus {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let pct = if sps.BatteryLifePercent <= 100 {
        Some(sps.BatteryLifePercent)
    } else {
        None
    };
    let life = if sps.BatteryLifeTime != u32::MAX {
        Some(sps.BatteryLifeTime)
    } else {
        None
    };
    let status_label = match (has_battery, on_ac, pct) {
        (false, Some(true), _) => "AC Power (Desktop / No Battery)".to_string(),
        (true, Some(true), Some(p)) if (sps.BatteryFlag & 8) != 0 => format!("Charging ({p}%)"),
        (true, Some(true), Some(p)) => format!("Plugged In ({p}%)"),
        (true, Some(false), Some(p)) => format!("On Battery ({p}%)"),
        _ => "Unknown".to_string(),
    };
    PowerStatus {
        has_battery,
        on_ac_power: on_ac,
        battery_percent: pct,
        battery_life_secs: life,
        status_label,
    }
}

// ── Motherboard & BIOS ──────────────────────────────────────────────────────

pub fn read_board_bios() -> (String, String) {
    let subkey = r"HARDWARE\DESCRIPTION\System\BIOS";
    let mfr = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "BaseBoardManufacturer").unwrap_or_default();
    let prod = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "BaseBoardProduct").unwrap_or_default();
    let bios_v = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "BIOSVendor").unwrap_or_default();
    let bios_ver = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "BIOSVersion").unwrap_or_default();
    let bios_date = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "BIOSReleaseDate").unwrap_or_default();

    let board = format!("{mfr} {prod}").trim().to_string();
    let bios = format!("{bios_v} {bios_ver} ({bios_date})")
        .replace(" ()", "")
        .trim()
        .to_string();
    (
        if board.is_empty() {
            "Unavailable".to_string()
        } else {
            board
        },
        if bios.is_empty() {
            "Unavailable".to_string()
        } else {
            bios
        },
    )
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }.is_err()
    {
        return None;
    }
    let res = read_reg_string_from_key(hkey, value_name);
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

fn read_reg_string_from_key(hkey: HKEY, value_name: &str) -> Option<String> {
    let val_w = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut size),
        )
    };
    if rc.is_err() || size == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    }
    .is_err()
    {
        return None;
    }
    let wide: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = wide_slice_to_string(&wide);
    (!s.is_empty()).then_some(s)
}

fn read_reg_dword_from_key(hkey: HKEY, value_name: &str) -> Option<u32> {
    let val_w = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    if unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut size),
        )
    }
    .is_ok()
        && reg_type == REG_DWORD
    {
        Some(val)
    } else {
        None
    }
}

// ── Windows Services (SCM) ──────────────────────────────────────────────────

pub fn list_services() -> Vec<ServiceEntry> {
    let mut out = Vec::new();
    let Ok(scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return out;
    };

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut resume = 0u32;
    let _ = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut needed,
            &mut count,
            Some(&mut resume),
            None,
        )
    };

    if needed > 0 {
        let mut resume2 = 0u32;
        let mut next_size = (needed as usize).max(4096);
        for _ in 0..32 {
            let words = next_size.div_ceil(std::mem::size_of::<u64>());
            let mut aligned_buf = vec![0u64; words];
            let byte_slice = unsafe {
                std::slice::from_raw_parts_mut(
                    aligned_buf.as_mut_ptr() as *mut u8,
                    aligned_buf.len() * std::mem::size_of::<u64>(),
                )
            };
            needed = 0;
            count = 0;
            let res = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    Some(byte_slice),
                    &mut needed,
                    &mut count,
                    Some(&mut resume2),
                    None,
                )
            };
            let more = res
                .as_ref()
                .err()
                .is_some_and(|e| e.code() == ERROR_MORE_DATA.to_hresult());
            if res.is_err() && !more {
                break;
            }
            let item_sz = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let max_items = (aligned_buf.len() * std::mem::size_of::<u64>()) / item_sz.max(1);
            let safe_count = (count as usize).min(max_items);
            let entries = unsafe {
                std::slice::from_raw_parts(
                    aligned_buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    safe_count,
                )
            };
            for e in entries {
                let name = if e.lpServiceName.0.is_null() {
                    String::new()
                } else {
                    unsafe { e.lpServiceName.to_string().unwrap_or_default() }
                };
                let display_name = if e.lpDisplayName.0.is_null() {
                    name.clone()
                } else {
                    unsafe { e.lpDisplayName.to_string().unwrap_or_default() }
                };
                let (status, running) = match e.ServiceStatusProcess.dwCurrentState {
                    SERVICE_RUNNING => ("Running", true),
                    SERVICE_STOPPED => ("Stopped", false),
                    SERVICE_START_PENDING => ("Starting", false),
                    SERVICE_STOP_PENDING => ("Stopping", false),
                    SERVICE_PAUSED => ("Paused", false),
                    SERVICE_PAUSE_PENDING => ("Pausing", false),
                    SERVICE_CONTINUE_PENDING => ("Resuming", false),
                    _ => ("Unknown", false),
                };
                let pid = if e.ServiceStatusProcess.dwProcessId > 0 {
                    Some(e.ServiceStatusProcess.dwProcessId)
                } else {
                    None
                };
                let (startup_type, description) = query_service_reg_meta(&name);
                out.push(ServiceEntry {
                    name,
                    display_name,
                    status: status.to_string(),
                    running,
                    startup_type,
                    pid,
                    description,
                });
            }
            if !more || resume2 == 0 {
                break;
            }
            next_size = (needed as usize).max(4096).min(16 * 1024 * 1024);
        }
    }

    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    out.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
    out
}

fn resolve_indirect_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('@') {
        return trimmed.to_string();
    }
    #[link(name = "shlwapi")]
    extern "system" {
        fn SHLoadIndirectString(
            psz_source: *const u16,
            psz_out_buf: *mut u16,
            cch_out_buf: u32,
            ppv_reserved: *mut std::ffi::c_void,
        ) -> i32;
    }
    let src = to_wide_null(trimmed);
    let mut out = vec![0u16; 512];
    let hr = unsafe {
        SHLoadIndirectString(
            src.as_ptr(),
            out.as_mut_ptr(),
            out.len() as u32,
            std::ptr::null_mut(),
        )
    };
    if hr == 0 {
        let resolved = wide_slice_to_string(&out);
        if !resolved.is_empty() {
            return resolved;
        }
    }
    String::new()
}

fn query_service_reg_meta(service_name: &str) -> (String, String) {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    let sub_w = to_wide_null(&subkey);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }
        .is_err()
    {
        return ("—".to_string(), String::new());
    }
    let start = read_reg_dword_from_key(hkey, "Start");
    let delayed = read_reg_dword_from_key(hkey, "DelayedAutostart").unwrap_or(0);
    let raw_desc = read_reg_string_from_key(hkey, "Description").unwrap_or_default();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    let st = match start {
        Some(0) => "Boot".to_string(),
        Some(1) => "System".to_string(),
        Some(2) if delayed != 0 => "Auto (Delayed)".to_string(),
        Some(2) => "Automatic".to_string(),
        Some(3) => "Manual".to_string(),
        Some(4) => "Disabled".to_string(),
        _ => "—".to_string(),
    };
    (st, resolve_indirect_string(&raw_desc))
}

// ── System Performance Counters (Commit / Pools / Handles / Threads / Kernel CPU %) ──

#[repr(C)]
struct RawPerformanceInfo {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawFileTime {
    low: u32,
    high: u32,
}

impl RawFileTime {
    #[inline]
    fn as_u64(self) -> u64 {
        ((self.high as u64) << 32) | (self.low as u64)
    }
}

struct MemPdhState {
    query: isize,
    standby_core: Option<isize>,
    standby_normal: Option<isize>,
    standby_reserve: Option<isize>,
    modified: Option<isize>,
    free_zero: Option<isize>,
}

static MEM_PDH: LazyLock<Mutex<Option<MemPdhState>>> = LazyLock::new(|| Mutex::new(None));

fn sample_memory_composition_pdh() -> (u64, u64, u64) {
    let Ok(mut guard) = MEM_PDH.lock() else {
        return (0, 0, 0);
    };
    if guard.is_none() {
        let mut q = PDH_HQUERY(std::ptr::null_mut());
        if unsafe { PdhOpenQueryW(None, 0, &mut q) } != 0 {
            return (0, 0, 0);
        }
        let add = |path: &str| -> Option<isize> {
            let w = to_wide_null(path);
            let mut c = PDH_HCOUNTER(std::ptr::null_mut());
            (unsafe { PdhAddEnglishCounterW(q, PCWSTR(w.as_ptr()), 0, &mut c) } == 0)
                .then_some(c.0 as isize)
        };
        let st = MemPdhState {
            query: q.0 as isize,
            standby_core: add(r"\Memory\Standby Cache Core Bytes"),
            standby_normal: add(r"\Memory\Standby Cache Normal Priority Bytes"),
            standby_reserve: add(r"\Memory\Standby Cache Reserve Bytes"),
            modified: add(r"\Memory\Modified Page List Bytes"),
            free_zero: add(r"\Memory\Free & Zero Page List Bytes"),
        };
        *guard = Some(st);
    }
    let Some(st) = guard.as_ref() else {
        return (0, 0, 0);
    };
    if unsafe { PdhCollectQueryData(PDH_HQUERY(st.query as *mut _)) } != 0 {
        return (0, 0, 0);
    }
    let read_u64 = |h: Option<isize>| -> u64 {
        let Some(raw) = h else {
            return 0;
        };
        let mut val = PDH_FMT_COUNTERVALUE::default();
        let rc = unsafe {
            PdhGetFormattedCounterValue(
                PDH_HCOUNTER(raw as *mut _),
                PDH_FMT_LARGE,
                None,
                &mut val,
            )
        };
        if rc == 0 {
            let v = unsafe { val.Anonymous.largeValue };
            v.max(0) as u64
        } else {
            0
        }
    };
    let standby = read_u64(st.standby_core)
        .saturating_add(read_u64(st.standby_normal))
        .saturating_add(read_u64(st.standby_reserve));
    let modified = read_u64(st.modified);
    let free = read_u64(st.free_zero);
    (standby, modified, free)
}

/// Detect visible top-level windows whose owning process is currently hung (`IsHungAppWindow`).
pub fn sample_hung_pids() -> std::collections::HashSet<u32> {
    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            cb: unsafe extern "system" fn(isize, isize) -> i32,
            lparam: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn IsHungAppWindow(hwnd: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    }

    unsafe extern "system" fn enum_cb(hwnd: isize, lparam: isize) -> i32 {
        if IsWindowVisible(hwnd) != 0 && IsHungAppWindow(hwnd) != 0 {
            let mut pid = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
            if pid > 4 {
                let set = &mut *(lparam as *mut std::collections::HashSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    let mut hung = std::collections::HashSet::new();
    unsafe {
        let _ = EnumWindows(enum_cb, &mut hung as *mut _ as isize);
    }
    hung
}

/// Sample OS scheduler parked status (`SYSTEM_CPU_SET_INFORMATION_PARKED = 0x1`) per logical core.
pub fn sample_parked_cores(logical_count: usize) -> Vec<bool> {
    let mut parked = vec![false; logical_count];
    if logical_count == 0 {
        return parked;
    }
    let mut needed = 0u32;
    unsafe {
        let _ = GetSystemCpuSetInformation(None, 0, &mut needed, None, Some(0));
    }
    if needed == 0 {
        return parked;
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words.max(1)];
    let ok = unsafe {
        GetSystemCpuSetInformation(
            Some(buf.as_mut_ptr() as *mut SYSTEM_CPU_SET_INFORMATION),
            needed,
            &mut needed,
            None,
            Some(0),
        )
        .as_bool()
    };
    if !ok {
        return parked;
    }
    let mut group_max: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    let mut entries: Vec<(u16, usize, bool)> = Vec::new();
    let raw = buf.as_ptr() as *const u8;
    let total = (needed as usize).min(buf.len() * std::mem::size_of::<u64>());
    let min_sz = std::mem::size_of::<SYSTEM_CPU_SET_INFORMATION>();
    let mut offset = 0usize;
    while offset + 8 <= total {
        let info = unsafe { &*(raw.add(offset) as *const SYSTEM_CPU_SET_INFORMATION) };
        let rec_size = info.Size as usize;
        if rec_size < 8 || offset.saturating_add(rec_size) > total {
            break;
        }
        if info.Type.0 == 0 && rec_size >= min_sz {
            let cs = unsafe { &info.Anonymous.CpuSet };
            let grp = cs.Group;
            let lidx = cs.LogicalProcessorIndex as usize;
            let flags = unsafe { cs.Anonymous1.AllFlags };
            let is_parked = (flags & 0x1) != 0;
            let e = group_max.entry(grp).or_insert(0);
            *e = (*e).max(lidx + 1);
            entries.push((grp, lidx, is_parked));
        }
        offset += rec_size;
    }
    let mut group_base: HashMap<u16, usize> = HashMap::new();
    let mut acc = 0usize;
    for (grp, cnt) in group_max {
        group_base.insert(grp, acc);
        acc += cnt;
    }
    for (grp, lidx, is_parked) in entries {
        if let Some(&base) = group_base.get(&grp) {
            let gidx = base + lidx;
            if gidx < parked.len() {
                parked[gidx] = is_parked;
            }
        }
    }
    parked
}

/// Fast single-pass snapshot of `(thread_count, handle_count)` per running PID.
pub fn sample_process_thread_handle_counts() -> HashMap<u32, (u32, u32)> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcessHandleCount(hprocess: isize, pdw_handle_count: *mut u32) -> i32;
    }

    let mut out = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut pe) }.is_ok() {
        loop {
            let pid = pe.th32ProcessID;
            let threads = pe.cntThreads;
            let mut handles = 0u32;
            if pid > 0 {
                if let Ok(hp) =
                    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                {
                    unsafe {
                        let _ = GetProcessHandleCount(hp.0 as isize, &mut handles);
                        let _ = CloseHandle(hp);
                    }
                }
            }
            out.insert(pid, (threads, handles));
            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    out
}

static PREV_SYS_TIMES: LazyLock<Mutex<Option<(u64, u64, u64)>>> =
    LazyLock::new(|| Mutex::new(None));

pub fn sample_system_perf_counters() -> SystemPerfCounters {
    #[link(name = "kernel32")]
    extern "system" {
        fn K32GetPerformanceInfo(p: *mut RawPerformanceInfo, cb: u32) -> i32;
        fn GetSystemTimes(
            idle: *mut RawFileTime,
            kernel: *mut RawFileTime,
            user: *mut RawFileTime,
        ) -> i32;
    }

    let mut out = SystemPerfCounters::default();
    let mut pi: RawPerformanceInfo = unsafe { std::mem::zeroed() };
    pi.cb = std::mem::size_of::<RawPerformanceInfo>() as u32;
    if unsafe { K32GetPerformanceInfo(&mut pi, pi.cb) } != 0 {
        let ps = pi.page_size as u64;
        out.commit_total_bytes = (pi.commit_total as u64).saturating_mul(ps);
        out.commit_limit_bytes = (pi.commit_limit as u64).saturating_mul(ps);
        out.system_cache_bytes = (pi.system_cache as u64).saturating_mul(ps);
        out.kernel_paged_bytes = (pi.kernel_paged as u64).saturating_mul(ps);
        out.kernel_nonpaged_bytes = (pi.kernel_nonpaged as u64).saturating_mul(ps);
        out.handle_count = pi.handle_count;
        out.process_count = pi.process_count;
        out.thread_count = pi.thread_count;
    }

    let (mut ft_idle, mut ft_kern, mut ft_user) =
        (RawFileTime::default(), RawFileTime::default(), RawFileTime::default());
    if unsafe { GetSystemTimes(&mut ft_idle, &mut ft_kern, &mut ft_user) } != 0 {
        let i = ft_idle.as_u64();
        let k = ft_kern.as_u64();
        let u = ft_user.as_u64();
        if let Ok(mut prev) = PREV_SYS_TIMES.lock() {
            if let Some((pi_t, pk_t, pu_t)) = *prev {
                let di = i.saturating_sub(pi_t);
                let dk = k.saturating_sub(pk_t);
                let du = u.saturating_sub(pu_t);
                let total = dk.saturating_add(du);
                // Windows GetSystemTimes `kernel` includes `idle` time!
                let kern_busy = dk.saturating_sub(di);
                if total > 0 {
                    out.kernel_cpu_pct =
                        Some(((kern_busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32);
                }
            }
            *prev = Some((i, k, u));
        }
    }
    let (standby, modified, free) = sample_memory_composition_pdh();
    out.standby_bytes = standby;
    out.modified_bytes = modified;
    out.free_bytes = free;
    out
}

/// Read exact physical `(sockets, l1_bytes, l2_bytes, l3_bytes)` via `GetLogicalProcessorInformationEx`.
pub fn read_cpu_cache_and_sockets() -> (usize, u64, u64, u64) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalProcessorInformationEx(
            relationship: u32,
            buffer: *mut u8,
            returned_len: *mut u32,
        ) -> i32;
    }

    let query_rel = |rel: u32| -> Vec<u8> {
        let mut needed = 0u32;
        unsafe {
            let _ = GetLogicalProcessorInformationEx(rel, std::ptr::null_mut(), &mut needed);
        }
        if needed == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe { GetLogicalProcessorInformationEx(rel, buf.as_mut_ptr(), &mut needed) };
        if ok != 0 {
            buf.truncate(needed as usize);
            buf
        } else {
            Vec::new()
        }
    };

    // RelationProcessorPackage = 3
    let pkg_buf = query_rel(3);
    let mut sockets = 0usize;
    let mut off = 0usize;
    while off + 8 <= pkg_buf.len() {
        let sz = u32::from_ne_bytes(pkg_buf[off + 4..off + 8].try_into().unwrap_or([0; 4])) as usize;
        if sz < 8 || off + sz > pkg_buf.len() {
            break;
        }
        sockets += 1;
        off += sz;
    }

    // RelationCache = 2 (each record is one unique physical cache instance)
    let cache_buf = query_rel(2);
    let (mut l1, mut l2, mut l3) = (0u64, 0u64, 0u64);
    let mut coff = 0usize;
    while coff + 16 <= cache_buf.len() {
        let sz =
            u32::from_ne_bytes(cache_buf[coff + 4..coff + 8].try_into().unwrap_or([0; 4])) as usize;
        if sz < 16 || coff + sz > cache_buf.len() {
            break;
        }
        let level = cache_buf[coff + 8];
        let cache_sz = u32::from_ne_bytes(
            cache_buf[coff + 12..coff + 16]
                .try_into()
                .unwrap_or([0; 4]),
        ) as u64;
        match level {
            1 => l1 = l1.saturating_add(cache_sz),
            2 => l2 = l2.saturating_add(cache_sz),
            3 => l3 = l3.saturating_add(cache_sz),
            _ => {}
        }
        coff += sz;
    }

    (sockets.max(1), l1, l2, l3)
}

// ── Hardware Physical Disk PDH Counters (\PhysicalDisk(*)\...) ──────────────

struct DiskPdhState {
    query: isize,
    read_b: isize,
    write_b: isize,
    active: Option<isize>,
    queue: Option<isize>,
    read_iops: Option<isize>,
    write_iops: Option<isize>,
}

static DISK_PDH: LazyLock<Mutex<Option<DiskPdhState>>> = LazyLock::new(|| Mutex::new(None));

pub fn sample_physical_disks() -> Vec<PhysicalDiskPerf> {
    let Ok(mut guard) = DISK_PDH.lock() else {
        return Vec::new();
    };
    if guard.is_none() {
        let mut q = PDH_HQUERY(std::ptr::null_mut());
        if unsafe { PdhOpenQueryW(None, 0, &mut q) } != 0 {
            return Vec::new();
        }
        let add = |path: &str| -> Option<isize> {
            let w = to_wide_null(path);
            let mut c = PDH_HCOUNTER(std::ptr::null_mut());
            (unsafe { PdhAddEnglishCounterW(q, PCWSTR(w.as_ptr()), 0, &mut c) } == 0)
                .then_some(c.0 as isize)
        };
        let (Some(rb), Some(wb)) = (
            add(r"\PhysicalDisk(*)\Disk Read Bytes/sec"),
            add(r"\PhysicalDisk(*)\Disk Write Bytes/sec"),
        ) else {
            unsafe {
                let _ = PdhCloseQuery(q);
            }
            return Vec::new();
        };
        let active = add(r"\PhysicalDisk(*)\% Disk Time");
        let queue = add(r"\PhysicalDisk(*)\Current Disk Queue Length");
        let read_iops = add(r"\PhysicalDisk(*)\Disk Reads/sec");
        let write_iops = add(r"\PhysicalDisk(*)\Disk Writes/sec");
        unsafe {
            let _ = PdhCollectQueryData(q);
        }
        *guard = Some(DiskPdhState {
            query: q.0 as isize,
            read_b: rb,
            write_b: wb,
            active,
            queue,
            read_iops,
            write_iops,
        });
        return Vec::new();
    }

    let Some(st) = guard.as_ref() else {
        return Vec::new();
    };
    if unsafe { PdhCollectQueryData(PDH_HQUERY(st.query as *mut _)) } != 0 {
        return Vec::new();
    }

    let mut map: std::collections::BTreeMap<String, PhysicalDiskPerf> =
        std::collections::BTreeMap::new();
    for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(st.read_b as *mut _)) {
        map.entry(inst.clone())
            .or_insert_with(|| PhysicalDiskPerf {
                instance: inst,
                ..Default::default()
            })
            .read_bps = v.max(0.0);
    }
    for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(st.write_b as *mut _)) {
        map.entry(inst.clone())
            .or_insert_with(|| PhysicalDiskPerf {
                instance: inst,
                ..Default::default()
            })
            .write_bps = v.max(0.0);
    }
    if let Some(c) = st.active {
        for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(c as *mut _)) {
            map.entry(inst.clone())
                .or_insert_with(|| PhysicalDiskPerf {
                    instance: inst,
                    ..Default::default()
                })
                .active_pct = (v as f32).clamp(0.0, 100.0);
        }
    }
    if let Some(c) = st.queue {
        for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(c as *mut _)) {
            map.entry(inst.clone())
                .or_insert_with(|| PhysicalDiskPerf {
                    instance: inst,
                    ..Default::default()
                })
                .queue_depth = (v as f32).max(0.0);
        }
    }
    if let Some(c) = st.read_iops {
        for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(c as *mut _)) {
            map.entry(inst.clone())
                .or_insert_with(|| PhysicalDiskPerf {
                    instance: inst,
                    ..Default::default()
                })
                .read_iops = (v as f32).max(0.0);
        }
    }
    if let Some(c) = st.write_iops {
        for (inst, v) in read_pdh_double_array(PDH_HCOUNTER(c as *mut _)) {
            map.entry(inst.clone())
                .or_insert_with(|| PhysicalDiskPerf {
                    instance: inst,
                    ..Default::default()
                })
                .write_iops = (v as f32).max(0.0);
        }
    }
    map.into_values().collect()
}

pub fn control_service(name: &str, action: ServiceAction) -> Result<String, String> {
    let desired = match action {
        ServiceAction::Start => SERVICE_START | SERVICE_QUERY_STATUS,
        ServiceAction::Stop => SERVICE_STOP | SERVICE_QUERY_STATUS,
        ServiceAction::Restart => SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
    };
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .map_err(|e| format!("OpenSCManagerW failed (Admin needed?): {e}"))?;
    let name_w = to_wide_null(name);
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), desired) } {
        Ok(s) => s,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return Err(format!("OpenServiceW('{name}') failed: {e}"));
        }
    };

    let res = match action {
        ServiceAction::Start => unsafe { StartServiceW(svc, None) }
            .map(|_| format!("Started service '{name}'"))
            .map_err(|e| format!("StartServiceW failed: {e}")),
        ServiceAction::Stop => {
            let mut status = SERVICE_STATUS::default();
            unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) }
                .map(|_| format!("Stop signal sent to '{name}'"))
                .map_err(|e| format!("ControlService(STOP) failed: {e}"))
        }
        ServiceAction::Restart => {
            let mut status = SERVICE_STATUS::default();
            let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(200));
                let mut qs = SERVICE_STATUS::default();
                if unsafe { QueryServiceStatus(svc, &mut qs) }.is_ok()
                    && qs.dwCurrentState == SERVICE_STOPPED
                {
                    break;
                }
            }
            unsafe { StartServiceW(svc, None) }
                .map(|_| format!("Restarted service '{name}'"))
                .map_err(|e| format!("Restart failed on StartServiceW: {e}"))
        }
    };

    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    res
}

// ── Startup Apps (Registry Run + Official StartupApproved) ──────────────────

pub fn list_startup_apps() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let sources: &[(HKEY, &str, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "User (HKCU)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Machine (HKLM)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            "Machine 32-bit (HKLM)",
        ),
    ];

    for &(root, run_key, approved_key, scope) in sources {
        let sub_w = to_wide_null(run_key);
        let mut hkey = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }
            .is_err()
        {
            continue;
        }
        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_buf = vec![0u8; 2048];
            let mut data_len = data_buf.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if rc.is_err() {
                if rc == ERROR_MORE_DATA {
                    // Retry with dynamic buffer on oversized startup value instead of truncating the loop.
                    let mut big_name = vec![0u16; (name_len as usize + 2).max(512)];
                    let mut big_name_len = big_name.len() as u32;
                    let mut big_data = vec![0u8; (data_len as usize + 4).max(4096)];
                    let mut big_data_len = big_data.len() as u32;
                    let rc2 = unsafe {
                        RegEnumValueW(
                            hkey,
                            index,
                            Some(PWSTR(big_name.as_mut_ptr())),
                            &mut big_name_len,
                            None,
                            Some(&mut val_type),
                            Some(big_data.as_mut_ptr()),
                            Some(&mut big_data_len),
                        )
                    };
                    if rc2.is_err() || (val_type != 1 && val_type != 2) {
                        index += 1;
                        continue;
                    }
                    let nm = String::from_utf16_lossy(&big_name[..big_name_len as usize]);
                    let wlen = (big_data_len as usize) / 2;
                    let wslice: Vec<u16> = big_data[..wlen * 2]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    let command = String::from_utf16_lossy(&wslice);
                    let enabled = is_startup_approved(root, approved_key, &nm);
                    let root_tag = if root == HKEY_CURRENT_USER { "HKCU" } else { "HKLM" };
                    entries.push(StartupEntry {
                        id: format!("{root_tag}|{approved_key}|{nm}"),
                        name: nm,
                        command,
                        location: format!("{root_tag}\\{run_key}"),
                        scope: scope.to_string(),
                        enabled,
                        can_toggle: true,
                    });
                    index += 1;
                    continue;
                }
                break;
            }
            if val_type != 1 && val_type != 2 {
                index += 1;
                continue;
            }
            index += 1;
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wide: Vec<u16> = data_buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let command = wide_slice_to_string(&wide);
            let enabled = is_startup_approved(root, approved_key, &name);
            let root_tag = if root == HKEY_CURRENT_USER { "HKCU" } else { "HKLM" };
            entries.push(StartupEntry {
                id: format!("{root_tag}|{approved_key}|{name}"),
                name,
                command,
                location: format!("{root_tag}\\{run_key}"),
                scope: scope.to_string(),
                enabled,
                can_toggle: true,
            });
        }
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }

    // Startup folders
    if let Some(appdata) = dirs::data_dir() {
        let folder = appdata
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        collect_startup_folder(&folder, "User Startup Folder", &mut entries);
    }
    let pd_root = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    let common_folder = pd_root.join(r"Microsoft\Windows\Start Menu\Programs\StartUp");
    collect_startup_folder(&common_folder, "All Users Startup Folder", &mut entries);

    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    entries
}

fn collect_startup_folder(dir: &std::path::Path, scope: &str, out: &mut Vec<StartupEntry>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        out.push(StartupEntry {
            id: format!("FOLDER|{}", p.display()),
            name: fname.to_string(),
            command: p.display().to_string(),
            location: dir.display().to_string(),
            scope: scope.to_string(),
            enabled: true,
            can_toggle: false,
        });
    }
}

fn is_startup_approved(root: HKEY, approved_key: &str, name: &str) -> bool {
    let sub_w = to_wide_null(approved_key);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut hkey) }.is_err()
    {
        return true;
    }
    let val_w = to_wide_null(name);
    let mut buf = [0u8; 16];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    }
    .is_ok();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if !ok || len == 0 {
        return true;
    }
    // Windows StartupApproved: even first byte (0x02, 0x06) = enabled; odd (0x03, 0x07) = disabled.
    (buf[0] & 1) == 0
}

pub fn toggle_startup_app(entry: &StartupEntry, enable: bool) -> Result<String, String> {
    let parts: Vec<&str> = entry.id.splitn(3, '|').collect();
    if parts.len() != 3 || (parts[0] != "HKCU" && parts[0] != "HKLM") {
        return Err("Only Registry Run entries support non-destructive toggle".to_string());
    }
    let root = if parts[0] == "HKCU" {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    let sub_w = to_wide_null(parts[1]);
    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    }
    .ok()
    .map_err(|e| format!("Cannot open StartupApproved key (Admin needed for HKLM?): {e}"))?;

    let mut data = [0u8; 12];
    data[0] = if enable { 0x02 } else { 0x03 };
    let val_w = to_wide_null(parts[2]);
    let res = unsafe { RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), Some(0), REG_BINARY, Some(&data)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res.ok()
        .map(|_| {
            format!(
                "{} startup item '{}'",
                if enable { "Enabled" } else { "Disabled" },
                entry.name
            )
        })
        .map_err(|e| format!("RegSetValueExW failed: {e}"))
}

// ── Installed Applications ──────────────────────────────────────────────────

pub fn list_installed_apps() -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let roots: &[(HKEY, &str)] = &[
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];

    for &(root, base) in roots {
        let base_w = to_wide_null(base);
        let mut hbase = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(base_w.as_ptr()), Some(0), KEY_READ, &mut hbase) }
            .is_err()
        {
            continue;
        }
        let mut idx = 0u32;
        loop {
            let mut sub_buf = [0u16; 256];
            let mut sub_len = sub_buf.len() as u32;
            if unsafe {
                RegEnumKeyExW(
                    hbase,
                    idx,
                    Some(PWSTR(sub_buf.as_mut_ptr())),
                    &mut sub_len,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .is_err()
            {
                break;
            }
            idx += 1;
            let mut hsub = HKEY::default();
            if unsafe {
                RegOpenKeyExW(hbase, PCWSTR(sub_buf.as_ptr()), Some(0), KEY_READ, &mut hsub)
            }
            .is_err()
            {
                continue;
            }
            if let Some(name) = read_reg_string_from_key(hsub, "DisplayName") {
                let sys_comp = read_reg_dword_from_key(hsub, "SystemComponent").unwrap_or(0);
                if sys_comp == 0 && seen.insert(name.to_lowercase()) {
                    let version =
                        read_reg_string_from_key(hsub, "DisplayVersion").unwrap_or_default();
                    let publisher =
                        read_reg_string_from_key(hsub, "Publisher").unwrap_or_default();
                    let install_date =
                        read_reg_string_from_key(hsub, "InstallDate").unwrap_or_default();
                    let size_kb = read_reg_dword_from_key(hsub, "EstimatedSize").map(u64::from);
                    let install_location =
                        read_reg_string_from_key(hsub, "InstallLocation").unwrap_or_default();
                    apps.push(InstalledApp {
                        name,
                        version,
                        publisher,
                        install_date,
                        size_kb,
                        install_location,
                    });
                }
            }
            unsafe {
                let _ = RegCloseKey(hsub);
            }
        }
        unsafe {
            let _ = RegCloseKey(hbase);
        }
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

// ── Active User Sessions (WTS) ──────────────────────────────────────────────

pub fn list_user_sessions() -> Vec<UserSession> {
    let mut out = Vec::new();
    let mut ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    if unsafe { WTSEnumerateSessionsW(None, 0, 1, &mut ptr, &mut count) }.is_err() || ptr.is_null()
    {
        return out;
    }

    let sessions = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
    for s in sessions {
        let username = wts_query_string(s.SessionId, WTSUserName).unwrap_or_default();
        if username.is_empty() {
            continue;
        }
        let domain = wts_query_string(s.SessionId, WTSDomainName).unwrap_or_default();
        let session_name = if s.pWinStationName.0.is_null() {
            String::new()
        } else {
            unsafe { s.pWinStationName.to_string().unwrap_or_default() }
        };
        #[allow(non_upper_case_globals)]
        let state = match s.State {
            WTSActive => "Active",
            WTSConnected => "Connected",
            WTSConnectQuery => "Connect Query",
            WTSShadow => "Shadow",
            WTSDisconnected => "Disconnected",
            WTSIdle => "Idle",
            WTSListen => "Listening",
            _ => "Other",
        };
        out.push(UserSession {
            username,
            domain,
            session_id: s.SessionId,
            session_name,
            state: state.to_string(),
        });
    }
    unsafe {
        WTSFreeMemory(ptr as *mut _);
    }
    out
}

fn wts_query_string(session_id: u32, info: WTS_INFO_CLASS) -> Option<String> {
    let mut buf: PWSTR = PWSTR::null();
    let mut bytes = 0u32;
    if unsafe { WTSQuerySessionInformationW(None, session_id, info, &mut buf, &mut bytes) }.is_err()
        || buf.0.is_null()
    {
        return None;
    }
    let s = unsafe { buf.to_string().ok() };
    unsafe {
        WTSFreeMemory(buf.0 as *mut _);
    }
    s.filter(|v| !v.is_empty())
}

// ── Drive SMART / Reliability (on-demand async) ─────────────────────────────

pub fn list_drive_smart() -> Vec<DriveSmartInfo> {
    let script = r#"
$disks = Get-PhysicalDisk -ErrorAction SilentlyContinue
$out = @()
foreach ($d in $disks) {
    $rel = $null
    try { $rel = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
    $out += [PSCustomObject]@{
        DeviceId = "$($d.DeviceId)"
        Model = "$($d.FriendlyName)"
        Serial = "$($d.SerialNumber)".Trim()
        BusType = "$($d.BusType)"
        MediaType = "$($d.MediaType)"
        Size = [uint64]($d.Size)
        Health = "$($d.HealthStatus)"
        Temp = if ($rel -and $null -ne $rel.Temperature -and $rel.Temperature -gt 0) { [double]$rel.Temperature } else { $null }
        Wear = if ($rel -and $null -ne $rel.Wear) { [int]$rel.Wear } else { $null }
        PowerOnHours = if ($rel -and $null -ne $rel.PowerOnHours) { [uint64]$rel.PowerOnHours } else { $null }
        ReadErrors = if ($rel -and $null -ne $rel.ReadErrorsTotal) { [uint64]$rel.ReadErrorsTotal } else { $null }
        WriteErrors = if ($rel -and $null -ne $rel.WriteErrorsTotal) { [uint64]$rel.WriteErrorsTotal } else { $null }
        HasSmart = ($null -ne $rel)
    }
}
$out | ConvertTo-Json -Compress
"#;
    let ps_exe = crate::platform::windows_system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = match std::process::Command::new(ps_exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => return Vec::new(),
    };
    if output.is_empty() {
        return Vec::new();
    }
    let val: serde_json::Value = match serde_json::from_str(&output) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match val {
        serde_json::Value::Array(a) => a,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => return Vec::new(),
    };
    let elevated = crate::winmanifest::is_elevated();
    arr.into_iter()
        .map(|d| {
            let has_smart = d["HasSmart"].as_bool().unwrap_or(false);
            let temp = d["Temp"].as_f64().map(|t| t as f32);
            let note = if has_smart && temp.is_some() {
                "SMART / NVMe counters active".to_string()
            } else if !elevated {
                "Elevate (Admin) for full SMART wear/temp counters".to_string()
            } else {
                "Controller does not expose detailed SMART counters".to_string()
            };
            DriveSmartInfo {
                device_id: format!("Disk {}", d["DeviceId"].as_str().unwrap_or("?")),
                model: d["Model"].as_str().unwrap_or("Unknown Drive").to_string(),
                serial: d["Serial"].as_str().unwrap_or("—").to_string(),
                interface_type: d["BusType"].as_str().unwrap_or("—").to_string(),
                media_type: d["MediaType"].as_str().unwrap_or("—").to_string(),
                size_bytes: d["Size"].as_u64().unwrap_or(0),
                health_status: d["Health"].as_str().unwrap_or("Unknown").to_string(),
                temperature_c: temp,
                wear_pct: d["Wear"].as_u64().map(|w| w.min(100) as u8),
                power_on_hours: d["PowerOnHours"].as_u64(),
                read_errors: d["ReadErrors"].as_u64(),
                write_errors: d["WriteErrors"].as_u64(),
                smart_note: note,
            }
        })
        .collect()
}

// ── Process Control ─────────────────────────────────────────────────────────

pub fn terminate_process(pid: u32, _force: bool) -> Result<(), String> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err("Refusing to terminate System or RustyTrace itself".to_string());
    }
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
    let res = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    res.map_err(|e| format!("TerminateProcess({pid}) failed: {e}"))
}

pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<(), String> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err("Refusing to suspend System or RustyTrace itself".to_string());
    }
    type NtProcFn = unsafe extern "system" fn(HANDLE) -> i32;
    let ntdll_w = to_wide_null("ntdll.dll");
    let hmod = unsafe { GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) }
        .map_err(|e| format!("GetModuleHandleW(ntdll) failed: {e}"))?;
    let fn_name = if suspend {
        b"NtSuspendProcess\0".as_ptr()
    } else {
        b"NtResumeProcess\0".as_ptr()
    };
    let proc_ptr = unsafe { GetProcAddress(hmod, windows::core::PCSTR(fn_name)) }
        .ok_or_else(|| "ntdll suspend/resume symbol unavailable".to_string())?;
    let func: NtProcFn = unsafe { std::mem::transmute(proc_ptr) };

    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
    let status = unsafe { func(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status == 0 {
        Ok(())
    } else {
        Err(format!("NTSTATUS 0x{:08X}", status as u32))
    }
}

pub fn set_process_priority(pid: u32, priority: ProcessPriority) -> Result<(), String> {
    let class = match priority {
        ProcessPriority::Idle => IDLE_PRIORITY_CLASS,
        ProcessPriority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
        ProcessPriority::Normal => NORMAL_PRIORITY_CLASS,
        ProcessPriority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
        ProcessPriority::High => HIGH_PRIORITY_CLASS,
        ProcessPriority::Realtime => REALTIME_PRIORITY_CLASS,
    };
    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
    let res = unsafe { SetPriorityClass(handle, class) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    res.map_err(|e| format!("SetPriorityClass({pid}) failed: {e}"))
}

pub fn get_process_priority(pid: u32) -> Option<ProcessPriority> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let cls = unsafe { GetPriorityClass(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    match PROCESS_CREATION_FLAGS(cls) {
        IDLE_PRIORITY_CLASS => Some(ProcessPriority::Idle),
        BELOW_NORMAL_PRIORITY_CLASS => Some(ProcessPriority::BelowNormal),
        NORMAL_PRIORITY_CLASS => Some(ProcessPriority::Normal),
        ABOVE_NORMAL_PRIORITY_CLASS => Some(ProcessPriority::AboveNormal),
        HIGH_PRIORITY_CLASS => Some(ProcessPriority::High),
        REALTIME_PRIORITY_CLASS => Some(ProcessPriority::Realtime),
        _ => None,
    }
}

pub fn get_process_affinity(pid: u32) -> Option<(u64, u64)> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcessAffinityMask(
            h_process: *mut std::ffi::c_void,
            proc_mask: *mut usize,
            sys_mask: *mut usize,
        ) -> i32;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let (mut pm, mut sm) = (0usize, 0usize);
    let ok = unsafe { GetProcessAffinityMask(handle.0, &mut pm, &mut sm) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    (ok != 0).then_some((pm as u64, sm as u64))
}

pub fn set_process_affinity(pid: u32, mask: u64) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot alter affinity of System process".to_string());
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn SetProcessAffinityMask(h_process: *mut std::ffi::c_void, mask: usize) -> i32;
    }
    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
    let ok = unsafe { SetProcessAffinityMask(handle.0, mask as usize) };
    let err = std::io::Error::last_os_error();
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok != 0 {
        Ok(())
    } else {
        Err(format!("SetProcessAffinityMask({pid}) failed: {err}"))
    }
}

pub fn set_process_efficiency_mode(pid: u32, enabled: bool) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot toggle Efficiency Mode on System process".to_string());
    }
    #[repr(C)]
    struct PowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn SetProcessInformation(
            h_process: *mut std::ffi::c_void,
            info_class: i32,
            info: *const std::ffi::c_void,
            info_size: u32,
        ) -> i32;
    }
    const PROCESS_POWER_THROTTLING: i32 = 4;
    const CURRENT_VERSION: u32 = 1;
    const EXECUTION_SPEED: u32 = 0x1;

    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
    let state = PowerThrottlingState {
        version: CURRENT_VERSION,
        control_mask: EXECUTION_SPEED,
        state_mask: if enabled { EXECUTION_SPEED } else { 0 },
    };
    let ok = unsafe {
        SetProcessInformation(
            handle.0,
            PROCESS_POWER_THROTTLING,
            &state as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<PowerThrottlingState>() as u32,
        )
    };
    let err = std::io::Error::last_os_error();
    if ok != 0 {
        // Match Windows 11 Task Manager EcoQoS: pair throttling with Idle / Normal priority class
        let _ = unsafe {
            SetPriorityClass(
                handle,
                if enabled {
                    IDLE_PRIORITY_CLASS
                } else {
                    NORMAL_PRIORITY_CLASS
                },
            )
        };
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok != 0 {
        Ok(())
    } else {
        Err(format!("SetProcessInformation(EcoQoS) failed: {err}"))
    }
}

pub fn launch_new_task(command_line: &str, elevated: bool) -> Result<(), String> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    // Split `"path with spaces" args...` or `program args...`
    let (file_part, args_part) = if let Some(rest) = command_line.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            (&rest[..end], rest[end + 1..].trim())
        } else {
            (command_line, "")
        }
    } else if let Some(sp) = command_line.find(char::is_whitespace) {
        (&command_line[..sp], command_line[sp..].trim())
    } else {
        (command_line, "")
    };

    let verb = to_wide_null(if elevated { "runas" } else { "open" });
    let file = to_wide_null(file_part);
    let params = to_wide_null(args_part);
    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            if args_part.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "Could not launch '{}' (ShellExecuteW code {})",
            file_part, hinst.0 as isize
        ))
    }
}

/// Launch an executable, shortcut (`.lnk`), script, or command line with optional arguments,
/// working directory, and UAC elevation, returning the spawned PID when available.
pub fn launch_process_with_options(
    command: &str,
    extra_args: &str,
    working_dir: &str,
    elevated: bool,
) -> Result<Option<u32>, String> {
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use windows::Win32::System::Threading::GetProcessId;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let (exe_part, inline_args) = crate::platform::split_command_and_args(command);
    if exe_part.is_empty() {
        return Err("Empty command line".to_string());
    }
    let combined_args = match (inline_args.is_empty(), extra_args.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => inline_args,
        (true, false) => extra_args.trim().to_string(),
        (false, false) => format!("{inline_args} {}", extra_args.trim()),
    };
    let cwd = working_dir.trim();
    let exe_lower = exe_part.to_ascii_lowercase();
    let is_direct_binary =
        !elevated && (exe_lower.ends_with(".exe") || exe_lower.ends_with(".com"));

    // For direct non-elevated executables that exist (or are plain names on PATH), prefer
    // `std::process::Command` with `raw_arg` so we reliably capture the child PID for affinity.
    if is_direct_binary && (Path::new(&exe_part).is_file() || !exe_part.contains(['\\', '/'])) {
        let mut cmd = std::process::Command::new(&exe_part);
        if !combined_args.is_empty() {
            cmd.raw_arg(&combined_args);
        }
        if !cwd.is_empty() && Path::new(cwd).is_dir() {
            cmd.current_dir(cwd);
        } else if let Some(parent) = Path::new(&exe_part).parent() {
            if parent.is_dir() {
                cmd.current_dir(parent);
            }
        }
        if let Ok(child) = cmd.spawn() {
            return Ok(Some(child.id()));
        }
    }

    // Fallback to ShellExecuteExW for `.lnk` shortcuts, scripts, URLs, or UAC elevation (`runas`).
    let verb = to_wide_null(if elevated { "runas" } else { "open" });
    let file = to_wide_null(&exe_part);
    let params = to_wide_null(&combined_args);
    let dir_w = to_wide_null(cwd);
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: if combined_args.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params.as_ptr())
        },
        lpDirectory: if cwd.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(dir_w.as_ptr())
        },
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut sei) }.map_err(|e| format!("Could not launch '{exe_part}': {e}"))?;
    let pid = if !sei.hProcess.is_invalid() && !sei.hProcess.0.is_null() {
        let id = unsafe { GetProcessId(sei.hProcess) };
        unsafe {
            let _ = CloseHandle(sei.hProcess);
        }
        (id != 0).then_some(id)
    } else {
        None
    };
    Ok(pid)
}
