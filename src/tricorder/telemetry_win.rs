//! Windows native 30 FPS telemetry backend for System Tricorder.
//!
//! Pure Rust FFI — zero Python, zero blocking WMI COM queries in the live loop:
//! - CPU & per-logical-core usage: `ntdll!NtQuerySystemInformation(SystemProcessorPerformanceInformation)`
//! - CPU thread topology (P/E cores + true HT/SMT sibling groups + sockets): `GetLogicalProcessorInformationEx`
//! - RAM usage: `GlobalMemoryStatusEx`
//! - DDR4 / DDR5 detection: SMBIOS Type 17 via `GetSystemFirmwareTable(RSMB)`
//! - Multi-GPU inventory + TDR/LUID recovery: DXGI `IDXGIAdapter1` + Registry 64-bit VRAM fallback
//! - Live GPU engine split (3D, Compute, Copy0, Copy1, Codec, iGPU): PDH `\GPU Engine(*)\Utilization Percentage`
//! - Dedicated background pollers with stale-data expiry:
//!   - Physical disk I/O (`\PhysicalDisk(*)\Disk Read/Write Bytes/sec`, 10 Hz, 5 s expiry)
//!   - GPU dedicated VRAM (`\GPU Adapter Memory(*)\Dedicated Usage`, 2 Hz, 5 s expiry)
//!   - CPU package power (`\Energy Meter(*)\Power`, 4 Hz, 2 s expiry, locale-neutral `PdhAddEnglishCounterW`)
//!   - AMD ADLX driver-native load / board power / VRAM (`amdadlx64.dll`, 4 Hz, 2 s expiry, safe `FreeLibrary` reload)
//!   - NVIDIA NVML driver-native load / board power / VRAM + TCC-mode GPUs (`nvml.dll`, 4 Hz WDDM / 15 Hz TCC, 2 s expiry)

use crate::tricorder::power::cpu_package_power_from_pdh;
use crate::tricorder::telemetry::{
    build_cpu_topology, is_amd_brand, publish_sample, sleep_interruptible, CpuTopology,
    DetectedGpu, DriveInfo, DriveSample, GpuSample, SensorPoller, TricorderHardware,
    TricorderSample, AMD_IGPU_DEV_IDS, ARC_DMODEL, VIRTUAL_GPU_NAMES,
};
use chrono::Local;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{c_char, c_void, CStr, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_BINARY, REG_DWORD, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{
    GetLogicalProcessorInformationEx, GetSystemCpuSetInformation, GetSystemFirmwareTable,
    GlobalMemoryStatusEx, RelationProcessorCore, RelationProcessorPackage,
    FIRMWARE_TABLE_PROVIDER, GROUP_AFFINITY, LOGICAL_PROCESSOR_RELATIONSHIP, MEMORYSTATUSEX,
    PROCESSOR_RELATIONSHIP, SYSTEM_CPU_SET_INFORMATION, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};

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

pub(crate) fn raise_current_thread_priority() {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
}

fn system32_dll_path(dll_name: &str) -> PathBuf {
    let windir = std::env::var_os("WINDIR").unwrap_or_else(|| "C:\\Windows".into());
    let sub = if std::mem::size_of::<usize>() == 8 {
        "System32"
    } else {
        "SysWOW64"
    };
    PathBuf::from(windir).join(sub).join(dll_name)
}

unsafe fn load_system_dll(dll_name: &str) -> Option<HMODULE> {
    let abs = system32_dll_path(dll_name);
    if abs.is_file() {
        let wide = to_wide_null(&abs.to_string_lossy());
        if let Ok(h) = LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) {
            if !h.is_invalid() {
                return Some(h);
            }
        }
    }
    // Strictly restrict search to System32 — never search CWD/app dir/PATH while elevated.
    let wide = to_wide_null(dll_name);
    LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
        .ok()
        .filter(|h| !h.is_invalid())
}

// ── CPU Brand & SMBIOS RAM Type ─────────────────────────────────────────────

fn read_cpu_brand() -> String {
    let subkey = to_wide_null(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(subkey.as_ptr()), Some(0), KEY_READ, &mut hkey) }.is_err() {
        return "CPU".to_string();
    }
    let val_name = to_wide_null("ProcessorNameString");
    let mut buf = [0u8; 512];
    let mut len = buf.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if res.is_ok() && kind == REG_SZ && len >= 2 {
        let words: Vec<u16> = buf[..len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = wide_slice_to_string(&words);
        if !s.is_empty() {
            return s;
        }
    }
    "CPU".to_string()
}

/// Read SMBIOS Type 17 (`Memory Device`) via `GetSystemFirmwareTable('RSMB')` to detect DDR4/DDR5.
fn detect_ram_type_smbios() -> String {
    const RSMB: FIRMWARE_TABLE_PROVIDER = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, None) };
    if needed < 12 || needed > 4 * 1024 * 1024 {
        return "RAM".to_string();
    }
    let mut buf = vec![0u8; needed as usize];
    let written = unsafe { GetSystemFirmwareTable(RSMB, 0, Some(&mut buf)) };
    if written < 12 {
        return "RAM".to_string();
    }
    let table_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let end = (8 + table_len).min(written as usize);
    let mut pos = 8usize;

    while pos + 4 <= end {
        let rec_type = buf[pos];
        let rec_len = buf[pos + 1] as usize;
        if rec_len < 4 || pos + rec_len > end {
            break;
        }
        if rec_type == 17 && rec_len >= 0x13 {
            let size_field = u16::from_le_bytes([buf[pos + 0x0C], buf[pos + 0x0D]]);
            if size_field > 0 && size_field != 0xFFFF {
                let mem_type = buf[pos + 0x12];
                let speed = if rec_len >= 0x17 {
                    u16::from_le_bytes([buf[pos + 0x15], buf[pos + 0x16]]) as u32
                } else {
                    0
                };
                let speed_mts = if speed == 0xFFFF && rec_len >= 0x58 {
                    u32::from_le_bytes([
                        buf[pos + 0x54],
                        buf[pos + 0x55],
                        buf[pos + 0x56],
                        buf[pos + 0x57],
                    ])
                } else {
                    speed
                };
                match mem_type {
                    34 => return "DDR5".to_string(),
                    35 => return "LPDDR5".to_string(),
                    26 => return "DDR4".to_string(),
                    29 | 30 => return "LPDDR4".to_string(),
                    24 => return "DDR3".to_string(),
                    _ if speed_mts >= 4800 => return "DDR5".to_string(),
                    _ if speed_mts >= 1600 => return "DDR4".to_string(),
                    _ => {}
                }
            }
        }
        if rec_type == 127 {
            break;
        }
        // Advance past double-NUL terminated string table
        let mut s = pos + rec_len;
        while s + 1 < end && !(buf[s] == 0 && buf[s + 1] == 0) {
            s += 1;
        }
        pos = s + 2;
    }
    "RAM".to_string()
}

// ── Exact CPU Topology (`GetLogicalProcessorInformationEx`) ─────────────────

fn count_processor_sockets() -> usize {
    let mut size = 0u32;
    unsafe {
        let _ = GetLogicalProcessorInformationEx(RelationProcessorPackage, None, &mut size);
    }
    if size == 0 {
        return 1;
    }
    let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words.max(1)];
    let ok = unsafe {
        GetLogicalProcessorInformationEx(
            RelationProcessorPackage,
            Some(buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX),
            &mut size,
        )
        .is_ok()
    };
    if !ok {
        return 1;
    }
    let raw_bytes = buf.as_ptr() as *const u8;
    let total = (size as usize).min(buf.len() * std::mem::size_of::<u64>());
    let mut sockets = 0usize;
    let mut off = 0usize;
    while off + 8 <= total {
        // Variable-length records may be smaller than `size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>()`
        // (whose union includes larger variants like GROUP_RELATIONSHIP), so read header fields directly.
        let rel = unsafe {
            std::ptr::read_unaligned(raw_bytes.add(off) as *const LOGICAL_PROCESSOR_RELATIONSHIP)
        };
        let rec_size =
            unsafe { std::ptr::read_unaligned(raw_bytes.add(off + 4) as *const u32) } as usize;
        if rec_size < 8 || off.saturating_add(rec_size) > total {
            break;
        }
        if rel == RelationProcessorPackage {
            sockets += 1;
        }
        off += rec_size;
    }
    sockets.max(1)
}

/// Query per-logical-CPU `(group, logical_idx_in_group, core_idx_in_group, efficiency_class)`
/// entries from `GetSystemCpuSetInformation` as a fallback / efficiency-class cross-check.
fn query_cpu_set_entries() -> Vec<(u16, usize, u8, u8)> {
    let mut needed = 0u32;
    unsafe {
        let _ = GetSystemCpuSetInformation(None, 0, &mut needed, None, Some(0));
    }
    if needed == 0 {
        return Vec::new();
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
        return Vec::new();
    }
    let raw = buf.as_ptr() as *const u8;
    let total = (needed as usize).min(buf.len() * std::mem::size_of::<u64>());
    let min_sz = std::mem::size_of::<SYSTEM_CPU_SET_INFORMATION>();
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 8 <= total {
        let rec_size = unsafe { std::ptr::read_unaligned(raw.add(off) as *const u32) } as usize;
        let rec_type = unsafe { std::ptr::read_unaligned(raw.add(off + 4) as *const i32) };
        if rec_size < 8 || off.saturating_add(rec_size) > total {
            break;
        }
        // CpuSetInformation == 0
        if rec_type == 0 && rec_size >= min_sz {
            let info =
                unsafe { std::ptr::read_unaligned(raw.add(off) as *const SYSTEM_CPU_SET_INFORMATION) };
            let cs = unsafe { info.Anonymous.CpuSet };
            entries.push((
                cs.Group,
                cs.LogicalProcessorIndex as usize,
                cs.CoreIndex,
                cs.EfficiencyClass,
            ));
        }
        off += rec_size;
    }
    entries
}

pub(crate) fn detect_cpu_topology(cpu_brand: &str) -> CpuTopology {
    let is_amd = is_amd_brand(cpu_brand);
    let num_sockets = count_processor_sockets();

    let mut size = 0u32;
    unsafe {
        let _ = GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut size);
    }
    let mut cores: Vec<(u8, Vec<usize>)> = Vec::new();
    if size > 0 {
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words.max(1)];
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                Some(buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX),
                &mut size,
            )
            .is_ok()
        };
        if ok {
            let raw_bytes = buf.as_ptr() as *const u8;
            let total = (size as usize).min(buf.len() * std::mem::size_of::<u64>());
            // Exact byte offsets for `RelationProcessorCore` (`rec_size` is typically 48 bytes
            // on x64, whereas the full `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` union is larger!).
            let anon_off =
                std::mem::offset_of!(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Anonymous);
            let eff_off = anon_off + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, EfficiencyClass);
            let gc_off = anon_off + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
            let gm_off = anon_off + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupMask);
            let gm_size = std::mem::size_of::<GROUP_AFFINITY>();
            let mut off = 0usize;
            while off + 8 <= total {
                let rel = unsafe {
                    std::ptr::read_unaligned(
                        raw_bytes.add(off) as *const LOGICAL_PROCESSOR_RELATIONSHIP
                    )
                };
                let rec_size = unsafe {
                    std::ptr::read_unaligned(raw_bytes.add(off + 4) as *const u32)
                } as usize;
                if rec_size < 8 || off.saturating_add(rec_size) > total {
                    break;
                }
                if rel == RelationProcessorCore && rec_size >= gm_off {
                    let eff = unsafe { *raw_bytes.add(off + eff_off) };
                    let raw_gc = unsafe {
                        std::ptr::read_unaligned(raw_bytes.add(off + gc_off) as *const u16)
                    } as usize;
                    let max_groups = rec_size.saturating_sub(gm_off) / gm_size.max(1);
                    let group_count = raw_gc.min(max_groups);
                    let mut logical = Vec::new();
                    for gi in 0..group_count {
                        let gm = unsafe {
                            std::ptr::read_unaligned(
                                raw_bytes.add(off + gm_off + gi * gm_size) as *const GROUP_AFFINITY,
                            )
                        };
                        let grp = gm.Group as usize;
                        let mask = gm.Mask as u64;
                        for bit in 0..64 {
                            if (mask & (1u64 << bit)) != 0 {
                                logical.push(grp * 64 + bit);
                            }
                        }
                    }
                    if !logical.is_empty() {
                        logical.sort_unstable();
                        cores.push((eff, logical));
                    }
                }
                off += rec_size;
            }
        }
    }

    // Fallback or EfficiencyClass cross-check via `GetSystemCpuSetInformation`
    let uniform_eff = cores
        .iter()
        .map(|(e, _)| *e)
        .min()
        == cores.iter().map(|(e, _)| *e).max();
    if cores.is_empty() || (!is_amd && uniform_eff) {
        let cs_entries = query_cpu_set_entries();
        if !cs_entries.is_empty() {
            if cores.is_empty() {
                // Reconstruct physical cores grouped by (Group, CoreIndex).
                let mut grouped: BTreeMap<(u16, u8), (u8, Vec<usize>)> = BTreeMap::new();
                for (grp, lidx, cidx, eff) in cs_entries {
                    let global_idx = (grp as usize) * 64 + lidx;
                    let ent = grouped.entry((grp, cidx)).or_insert_with(|| (eff, Vec::new()));
                    ent.0 = ent.0.max(eff);
                    ent.1.push(global_idx);
                }
                cores = grouped.into_values().collect();
            } else {
                let cs_min = cs_entries.iter().map(|t| t.3).min().unwrap_or(0);
                let cs_max = cs_entries.iter().map(|t| t.3).max().unwrap_or(0);
                if cs_max > cs_min {
                    let mut eff_by_cpu: HashMap<usize, u8> = HashMap::with_capacity(cs_entries.len());
                    for (grp, lidx, _, eff) in cs_entries {
                        eff_by_cpu.insert((grp as usize) * 64 + lidx, eff);
                    }
                    for (eff, logical) in &mut cores {
                        if let Some(best) = logical
                            .iter()
                            .filter_map(|id| eff_by_cpu.get(id).copied())
                            .max()
                        {
                            *eff = best;
                        }
                    }
                }
            }
        }
    }

    let fallback_logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    build_cpu_topology(is_amd, num_sockets, cores, fallback_logical)
}

// ── Fast 30 Hz CPU Sampler (`NtQuerySystemInformation`) ─────────────────────

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SysProcPerfInfo {
    idle_time: i64,
    kernel_time: i64, // includes idle_time
    user_time: i64,
    reserved1: [i64; 2],
    reserved2: u32,
    _pad: u32,
}

type NtQuerySystemInformationFn =
    unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
type NtQuerySystemInformationExFn =
    unsafe extern "system" fn(u32, *const c_void, u32, *mut c_void, u32, *mut u32) -> i32;

/// Query `SystemProcessorPerformanceInformation` (class 8) across all active Windows processor
/// groups for CPUs with >64 logical processors.
fn query_all_processor_groups_perf(expected_logical: usize) -> Option<Vec<SysProcPerfInfo>> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetActiveProcessorGroupCount() -> u16;
    }
    let groups = unsafe { GetActiveProcessorGroupCount() };
    if groups <= 1 {
        return None;
    }
    let query_ex: NtQuerySystemInformationExFn = unsafe {
        let ntdll_w = to_wide_null("ntdll.dll");
        let h = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())).ok()?;
        let p = GetProcAddress(h, PCSTR(b"NtQuerySystemInformationEx\0".as_ptr()))?;
        std::mem::transmute(p)
    };
    let item_sz = std::mem::size_of::<SysProcPerfInfo>();
    let mut all = vec![SysProcPerfInfo::default(); expected_logical.max(groups as usize * 64)];
    let mut max_filled = 0usize;
    for grp in 0..groups {
        let mut g_buf = vec![SysProcPerfInfo::default(); 64];
        let mut ret_len = 0u32;
        let status = unsafe {
            query_ex(
                8,
                &grp as *const u16 as *const c_void,
                std::mem::size_of::<u16>() as u32,
                g_buf.as_mut_ptr() as *mut c_void,
                (g_buf.len() * item_sz) as u32,
                &mut ret_len,
            )
        };
        if status < 0 {
            return None;
        }
        let n = (ret_len as usize / item_sz).min(64);
        let base = (grp as usize) * 64;
        if base + n > all.len() {
            all.resize(base + n, SysProcPerfInfo::default());
        }
        all[base..base + n].copy_from_slice(&g_buf[..n]);
        max_filled = max_filled.max(base + n);
    }
    all.truncate(max_filled);
    (!all.is_empty()).then_some(all)
}

struct WinCpuSampler {
    nt_query: Option<NtQuerySystemInformationFn>,
    prev: Vec<SysProcPerfInfo>,
    prev_pct: Vec<f32>,
    prev_total_pct: f32,
    logical_count: usize,
}

impl WinCpuSampler {
    fn new(logical_count: usize) -> Self {
        let nt_query = unsafe {
            let ntdll_w = to_wide_null("ntdll.dll");
            GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())).ok().and_then(|h| {
                GetProcAddress(h, PCSTR(b"NtQuerySystemInformation\0".as_ptr()))
                    .map(|p| std::mem::transmute::<_, NtQuerySystemInformationFn>(p))
            })
        };
        let mut s = Self {
            nt_query,
            prev: Vec::new(),
            prev_pct: Vec::new(),
            prev_total_pct: 0.0,
            logical_count: logical_count.max(1),
        };
        // Prime initial snapshot
        let _ = s.sample();
        s
    }

    fn sample(&mut self) -> (f32, HashMap<usize, f32>) {
        let mut per_core = HashMap::with_capacity(self.logical_count);
        let Some(query) = self.nt_query else {
            return (0.0, per_core);
        };
        let item_sz = std::mem::size_of::<SysProcPerfInfo>();
        let mut cap = self.logical_count.max(1);
        let mut curr = vec![SysProcPerfInfo::default(); cap];
        let mut ret_len = 0u32;
        let mut status = -1i32;
        for _ in 0..3 {
            let byte_len = (cap * item_sz) as u32;
            ret_len = 0;
            status = unsafe { query(8, curr.as_mut_ptr() as *mut c_void, byte_len, &mut ret_len) };
            // STATUS_INFO_LENGTH_MISMATCH (0xC0000004)
            if status == 0xC000_0004u32 as i32 && ret_len as usize > cap * item_sz {
                cap = (ret_len as usize).div_ceil(item_sz).min(1024);
                curr.resize(cap, SysProcPerfInfo::default());
                continue;
            }
            break;
        }
        if status < 0 {
            return (0.0, per_core);
        }
        let count = (ret_len as usize / item_sz).min(cap);
        // On multi-group systems (>64 logical CPUs), also query SystemProcessorPerformanceInformationEx
        // via ntdll!NtQuerySystemInformationEx per processor group when Group 0 alone is smaller.
        if count < self.logical_count {
            if let Some(ex_rows) = query_all_processor_groups_perf(self.logical_count) {
                curr = ex_rows;
            } else {
                curr.truncate(count);
            }
        } else {
            curr.truncate(count);
        }
        let count = curr.len();
        if self.prev.len() != count {
            self.prev = curr;
            self.prev_pct = vec![0.0; count];
            self.prev_total_pct = 0.0;
            for i in 0..count {
                per_core.insert(i, 0.0);
            }
            return (0.0, per_core);
        }
        let mut total_busy = 0.0f64;
        let mut total_all = 0.0f64;
        for i in 0..count {
            let di = curr[i].idle_time.saturating_sub(self.prev[i].idle_time).max(0) as f64;
            let dk = curr[i].kernel_time.saturating_sub(self.prev[i].kernel_time).max(0) as f64;
            let du = curr[i].user_time.saturating_sub(self.prev[i].user_time).max(0) as f64;
            let tot = dk + du;
            let busy = (tot - di).max(0.0);
            // Carry forward last reading if no 15.6ms kernel tick elapsed yet (prevents false 0% drops).
            let pct = if tot > 0.0 {
                let p = ((busy / tot) * 100.0).clamp(0.0, 100.0) as f32;
                self.prev_pct[i] = p;
                p
            } else {
                self.prev_pct[i]
            };
            per_core.insert(i, pct);
            total_busy += busy;
            total_all += tot;
        }
        self.prev = curr;
        let total_pct = if total_all > 0.0 {
            let p = ((total_busy / total_all) * 100.0).clamp(0.0, 100.0) as f32;
            self.prev_total_pct = p;
            p
        } else {
            self.prev_total_pct
        };
        (total_pct, per_core)
    }
}

fn sample_ram_gb() -> (f32, f32, f32) {
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_err() || mem.ullTotalPhys == 0 {
        return (0.0, 0.0, 0.0);
    }
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let total = mem.ullTotalPhys as f64 / GIB;
    let used = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys) as f64 / GIB;
    let pct = (used / total * 100.0).clamp(0.0, 100.0);
    (total as f32, used as f32, pct as f32)
}

// ── Reusable PDH Array Sampler ──────────────────────────────────────────────

struct PdhArraySampler {
    query: PDH_HQUERY,
    counter: PDH_HCOUNTER,
    ok: bool,
}

unsafe impl Send for PdhArraySampler {}

impl PdhArraySampler {
    fn open(english_path: &str) -> Self {
        let mut query = PDH_HQUERY(std::ptr::null_mut());
        if unsafe { PdhOpenQueryW(None, 0, &mut query) } != 0 {
            return Self {
                query: PDH_HQUERY(std::ptr::null_mut()),
                counter: PDH_HCOUNTER(std::ptr::null_mut()),
                ok: false,
            };
        }
        let path_w = to_wide_null(english_path);
        let mut counter = PDH_HCOUNTER(std::ptr::null_mut());
        if unsafe { PdhAddEnglishCounterW(query, PCWSTR(path_w.as_ptr()), 0, &mut counter) } != 0 {
            unsafe {
                let _ = PdhCloseQuery(query);
            }
            return Self {
                query: PDH_HQUERY(std::ptr::null_mut()),
                counter: PDH_HCOUNTER(std::ptr::null_mut()),
                ok: false,
            };
        }
        unsafe {
            let _ = PdhCollectQueryData(query);
        }
        Self {
            query,
            counter,
            ok: true,
        }
    }

    fn sample(&self, lowercase_names: bool) -> Vec<(String, f64)> {
        if !self.ok {
            return Vec::new();
        }
        if unsafe { PdhCollectQueryData(self.query) } != 0 {
            return Vec::new();
        }
        read_pdh_counter_array(self.counter, lowercase_names)
    }

    fn close(&mut self) {
        if self.ok && !self.query.0.is_null() {
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
        self.query = PDH_HQUERY(std::ptr::null_mut());
        self.counter = PDH_HCOUNTER(std::ptr::null_mut());
        self.ok = false;
    }
}

impl Drop for PdhArraySampler {
    fn drop(&mut self) {
        self.close();
    }
}

fn read_pdh_counter_array(counter: PDH_HCOUNTER, lowercase_names: bool) -> Vec<(String, f64)> {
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
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        // Accept both PDH_CSTATUS_VALID_DATA (0) and PDH_CSTATUS_NEW_DATA (1)
        // to match System Tricorder and avoid dropping fresh counter samples.
        if (item.FmtValue.CStatus != 0 && item.FmtValue.CStatus != 1) || item.szName.0.is_null() {
            continue;
        }
        let val = unsafe { item.FmtValue.Anonymous.doubleValue };
        if !val.is_finite() || val < 0.0 {
            continue;
        }
        let raw = unsafe { item.szName.to_string().unwrap_or_default() };
        let name = if lowercase_names {
            raw.to_ascii_lowercase()
        } else {
            raw
        };
        out.push((name, val));
    }
    out
}

// ── Physical Disk I/O via PDH `\PhysicalDisk(*)` ────────────────────────────

struct PdhDiskSampler {
    query: PDH_HQUERY,
    read_c: PDH_HCOUNTER,
    write_c: PDH_HCOUNTER,
    ok: bool,
}

unsafe impl Send for PdhDiskSampler {}

impl PdhDiskSampler {
    fn open() -> Self {
        let mut query = PDH_HQUERY(std::ptr::null_mut());
        if unsafe { PdhOpenQueryW(None, 0, &mut query) } != 0 {
            return Self::empty();
        }
        let rw = to_wide_null(r"\PhysicalDisk(*)\Disk Read Bytes/sec");
        let ww = to_wide_null(r"\PhysicalDisk(*)\Disk Write Bytes/sec");
        let mut read_c = PDH_HCOUNTER(std::ptr::null_mut());
        let mut write_c = PDH_HCOUNTER(std::ptr::null_mut());
        let ok_r =
            unsafe { PdhAddEnglishCounterW(query, PCWSTR(rw.as_ptr()), 0, &mut read_c) } == 0;
        let ok_w =
            unsafe { PdhAddEnglishCounterW(query, PCWSTR(ww.as_ptr()), 0, &mut write_c) } == 0;
        if !ok_r || !ok_w {
            unsafe {
                let _ = PdhCloseQuery(query);
            }
            return Self::empty();
        }
        unsafe {
            let _ = PdhCollectQueryData(query);
        }
        Self {
            query,
            read_c,
            write_c,
            ok: true,
        }
    }

    fn empty() -> Self {
        Self {
            query: PDH_HQUERY(std::ptr::null_mut()),
            read_c: PDH_HCOUNTER(std::ptr::null_mut()),
            write_c: PDH_HCOUNTER(std::ptr::null_mut()),
            ok: false,
        }
    }

    fn sample_map(&self) -> Option<(f32, f32, HashMap<String, (f32, f32)>)> {
        if !self.ok {
            return None;
        }
        if unsafe { PdhCollectQueryData(self.query) } != 0 {
            return None;
        }
        const MIB: f64 = 1024.0 * 1024.0;
        let mut agg_r = 0.0f32;
        let mut agg_w = 0.0f32;
        let mut map: HashMap<String, (f32, f32)> = HashMap::new();
        for (inst, bps) in read_pdh_counter_array(self.read_c, false) {
            let mbps = (bps / MIB).max(0.0) as f32;
            if inst.eq_ignore_ascii_case("_Total") {
                agg_r = mbps;
            } else if let Some((key, _)) = parse_pdh_physical_disk_instance(&inst) {
                map.entry(key).or_default().0 = mbps;
            }
        }
        for (inst, bps) in read_pdh_counter_array(self.write_c, false) {
            let mbps = (bps / MIB).max(0.0) as f32;
            if inst.eq_ignore_ascii_case("_Total") {
                agg_w = mbps;
            } else if let Some((key, _)) = parse_pdh_physical_disk_instance(&inst) {
                map.entry(key).or_default().1 = mbps;
            }
        }
        Some((agg_r, agg_w, map))
    }

    fn close(&mut self) {
        if self.ok && !self.query.0.is_null() {
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
        self.ok = false;
        self.query = PDH_HQUERY(std::ptr::null_mut());
    }
}

impl Drop for PdhDiskSampler {
    fn drop(&mut self) {
        self.close();
    }
}

/// Parse PDH `\PhysicalDisk(*)` instance name like `"0 C:"` or `"1 D: E:"` into
/// `("PhysicalDrive0", "C:")` or `("PhysicalDrive1", "D:/E:")`.
fn parse_pdh_physical_disk_instance(inst: &str) -> Option<(String, String)> {
    let trimmed = inst.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("_Total") {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let idx_str = parts.next()?;
    let idx: u32 = idx_str.parse().ok()?;
    let key = format!("PhysicalDrive{idx}");
    let letters: Vec<String> = parts
        .filter(|tok| {
            let b = tok.as_bytes();
            b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
        })
        .map(|tok| tok.to_ascii_uppercase())
        .collect();
    let label = if letters.is_empty() {
        format!("Drive {idx}")
    } else {
        letters.join("/")
    };
    Some((key, label))
}

fn enumerate_physical_drives() -> Vec<DriveInfo> {
    let sampler = PdhDiskSampler::open();
    if !sampler.ok {
        return vec![DriveInfo {
            key: "all".to_string(),
            label: "All Drives".to_string(),
        }];
    }
    // Second quick collect lets PDH populate instance labels cleanly
    std::thread::sleep(Duration::from_millis(15));
    let _ = unsafe { PdhCollectQueryData(sampler.query) };
    let rows = read_pdh_counter_array(sampler.read_c, false);
    let mut by_idx: BTreeMap<u32, DriveInfo> = BTreeMap::new();
    for (inst, _) in rows {
        if let Some((key, label)) = parse_pdh_physical_disk_instance(&inst) {
            if let Ok(idx) = key.trim_start_matches("PhysicalDrive").parse::<u32>() {
                by_idx.insert(idx, DriveInfo { key, label });
            }
        }
    }
    if by_idx.is_empty() {
        vec![DriveInfo {
            key: "all".to_string(),
            label: "All Drives".to_string(),
        }]
    } else {
        by_idx.into_values().collect()
    }
}

// ── DXGI Multi-GPU Map + Registry VRAM Fallback ─────────────────────────────

#[derive(Clone)]
struct DxgiAdapterInfo {
    luid_key: String, // "luid_0x00000000_0x00012345"
    dev_id: String,   // "0x7550"
    vendor_id: u32,
    vram_gb: f64,
    name: String,
    is_igpu: bool,
}

/// Round reported dedicated VRAM (GiB) up to the nominal hardware capacity.
/// Matches System Tricorder v2.8.0: handles ~100–350 MiB firmware carve-outs
/// (`15.81 -> 16`, `31.72 -> 32`, `15.4 -> 16`) without bumping slight float
/// overshoot (`16.01 -> 16`).
pub(crate) fn round_vram_gb(vram_gb: f64) -> f64 {
    if !vram_gb.is_finite() || vram_gb < 0.5 {
        return 0.0;
    }
    (vram_gb - 0.05).ceil().max(1.0)
}

fn read_reg_sz_value(hkey: HKEY, name: &str) -> String {
    let val_w = to_wide_null(name);
    let mut buf = [0u8; 512];
    let mut len = buf.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if res.is_ok() && kind == REG_SZ && len >= 2 {
        let words: Vec<u16> = buf[..len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        wide_slice_to_string(&words)
    } else {
        String::new()
    }
}

fn parse_pci_ven_dev(matching_id: &str) -> (u32, u32, String) {
    let low = matching_id.to_ascii_lowercase();
    let ven = low
        .find("ven_")
        .and_then(|p| low.get(p + 4..p + 8))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .unwrap_or(0);
    let dev = low
        .find("dev_")
        .and_then(|p| low.get(p + 4..p + 8))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .unwrap_or(0);
    let dev_hex = if dev != 0 {
        format!("0x{dev:04X}")
    } else {
        String::new()
    };
    (ven, dev, dev_hex)
}

/// Read discrete GPU `(dev_id_hex, driver_desc, rounded_vram_gb)` rows from Registry.
///
/// Queries both `HardwareInformation.qwMemorySize` (64-bit) and
/// `HardwareInformation.MemorySize` (32-bit fallback), and excludes virtual
/// adapters and integrated GPUs (recent Intel iGPU drivers write 27+ GB of
/// *shared* system RAM into `qwMemorySize`).
fn read_registry_gpu_vram_entries() -> Vec<(String, String, f64)> {
    const DISPLAY_CLASS: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let class_w = to_wide_null(DISPLAY_CLASS);
    let mut root = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(class_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut root,
        )
    }
    .is_err()
    {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 64];
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                root,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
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
        let sub = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if sub.len() != 4 || !sub.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let sub_w = to_wide_null(&sub);
        let mut sk = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), Some(0), KEY_READ, &mut sk) }
            .is_err()
        {
            continue;
        }
        let desc = read_reg_sz_value(sk, "DriverDesc");
        let matching_id = read_reg_sz_value(sk, "MatchingDeviceId");
        let nl = desc.to_ascii_lowercase();
        let is_virtual = !nl.is_empty() && VIRTUAL_GPU_NAMES.iter().any(|v| nl.contains(v));
        let (ven_id, dev_num, dev_hex) = parse_pci_ven_dev(&matching_id);
        let inferred_ven = if ven_id != 0 {
            ven_id
        } else if nl.contains("intel") {
            0x8086
        } else if nl.contains("amd") || nl.contains("radeon") {
            0x1002
        } else if nl.contains("nvidia") || nl.contains("geforce") {
            0x10DE
        } else {
            0
        };
        // Never pass Registry qwMemorySize as dedicated VRAM when classifying iGPUs.
        let is_igpu = (!desc.is_empty() || dev_num != 0)
            && classify_windows_igpu(&desc, inferred_ven, dev_num, 0.0);

        if !is_virtual && !is_igpu {
            let mut best_gb = 0.0f64;
            for val_name in ["HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize"] {
                let qw_name = to_wide_null(val_name);
                let mut data = [0u8; 8];
                let mut data_len = data.len() as u32;
                let mut kind = REG_VALUE_TYPE::default();
                if unsafe {
                    RegQueryValueExW(
                        sk,
                        PCWSTR(qw_name.as_ptr()),
                        None,
                        Some(&mut kind),
                        Some(data.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                }
                .is_ok()
                {
                    let bytes = match (kind, data_len) {
                        (REG_QWORD, 8) | (REG_BINARY, 8) => u64::from_le_bytes(data),
                        (REG_DWORD, 4) | (REG_BINARY, 4) => {
                            u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as u64
                        }
                        _ => 0,
                    };
                    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                    best_gb = best_gb.max(gb);
                }
            }
            let rounded = round_vram_gb(best_gb);
            if rounded >= 1.0 {
                entries.push((dev_hex, desc, rounded));
            }
        }
        unsafe {
            let _ = RegCloseKey(sk);
        }
    }
    unsafe {
        let _ = RegCloseKey(root);
    }
    entries.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    entries
}

fn classify_windows_igpu(name: &str, vendor_id: u32, device_id: u32, vram_gb: f64) -> bool {
    let nl = name.to_ascii_lowercase();
    let dev_hex = format!("{device_id:04x}");
    match vendor_id {
        0x1002 | 0x1022 => {
            // Check known AMD APU device IDs *before* VRAM size so Ryzen APUs with
            // >= 2 GB BIOS UMA framebuffer carved out stay classified as iGPUs.
            if device_id != 0 && AMD_IGPU_DEV_IDS.contains(&dev_hex.as_str()) {
                return true;
            }
            if nl.contains("rx ")
                || nl.contains("radeon rx")
                || nl.contains("ai pro")
                || nl.contains("radeon pro")
                || nl.contains("instinct")
                || nl.contains("firepro")
            {
                return false;
            }
            if vram_gb >= 2.0 {
                return false;
            }
            nl.contains("radeon(tm) graphics")
                || nl.contains("radeon graphics")
                || nl.contains("vega")
        }
        0x8086 => {
            let is_arc_dgpu = vram_gb >= 2.0 || ARC_DMODEL.iter().any(|m| nl.contains(m));
            !is_arc_dgpu
        }
        0x10DE => false,
        _ => false,
    }
}

fn enumerate_dxgi_adapters() -> Vec<DxgiAdapterInfo> {
    let mut out = Vec::new();
    let mut seen_luids = HashSet::new();
    let factory: IDXGIFactory1 = match unsafe { CreateDXGIFactory1() } {
        Ok(f) => f,
        Err(_) => return out,
    };
    let mut i = 0u32;
    loop {
        let adapter: IDXGIAdapter1 = match unsafe { factory.EnumAdapters1(i) } {
            Ok(a) => a,
            Err(_) => break,
        };
        i += 1;
        let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
            continue;
        };
        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
            continue;
        }
        let name = wide_slice_to_string(&desc.Description);
        let nl = name.to_ascii_lowercase();
        if name.is_empty() || VIRTUAL_GPU_NAMES.iter().any(|v| nl.contains(v)) {
            continue;
        }
        let luid_key = format!(
            "luid_0x{:08x}_0x{:08x}",
            desc.AdapterLuid.HighPart as u32, desc.AdapterLuid.LowPart
        );
        if !seen_luids.insert(luid_key.clone()) {
            continue;
        }
        let vram_gb = desc.DedicatedVideoMemory as f64 / (1024.0 * 1024.0 * 1024.0);
        let is_igpu = classify_windows_igpu(&name, desc.VendorId, desc.DeviceId, vram_gb);
        out.push(DxgiAdapterInfo {
            luid_key,
            dev_id: format!("0x{:04X}", desc.DeviceId),
            vendor_id: desc.VendorId,
            vram_gb,
            name,
            is_igpu,
        });
    }
    out.sort_by(|a, b| {
        a.is_igpu
            .cmp(&b.is_igpu)
            .then_with(|| b.vram_gb.partial_cmp(&a.vram_gb).unwrap_or(std::cmp::Ordering::Equal))
    });
    out
}

fn dxgi_luid_map() -> HashMap<String, DxgiAdapterInfo> {
    enumerate_dxgi_adapters()
        .into_iter()
        .map(|a| (a.luid_key.clone(), a))
        .collect()
}

// ── Native AMD ADLX C ABI FFI (`amdadlx64.dll`) ─────────────────────────────

#[derive(Clone, Debug)]
struct AdlxSample {
    name: String,
    device_id: String,
    usage_percent: Option<f32>,
    power_watts: Option<f32>,
    vram_used_gb: Option<f32>,
}

struct AdlxGpuEntry {
    ptr: *mut c_void,
    name: String,
    device_id: String,
    usage_supported: bool,
    gpu_power_supported: bool,
    board_power_supported: bool,
    vram_supported: bool,
}

type AdlxInit2Fn = unsafe extern "C" fn(u64, *mut *mut c_void, *mut *mut c_void) -> i32;
type AdlxInit1Fn = unsafe extern "C" fn(u64, *mut *mut c_void) -> i32;
type AdlxTermFn = unsafe extern "C" fn() -> i32;

struct AdlxSampler {
    dll: Option<HMODULE>,
    terminate: Option<AdlxTermFn>,
    initialized: bool,
    started: bool,
    ok: bool,
    system: *mut c_void,
    perf: *mut c_void,
    gpus: Vec<AdlxGpuEntry>,
}

unsafe impl Send for AdlxSampler {}

impl AdlxSampler {
    const CLIENT_VERSION: u64 = (1u64 << 48) | (4u64 << 32) | 110u64;

    fn is_success(code: i32) -> bool {
        matches!(code, 0 | 1 | 2)
    }

    unsafe fn vtable_entry(obj: *mut c_void, index: usize) -> Option<*const c_void> {
        if obj.is_null() {
            return None;
        }
        let vtbl = *(obj as *const *const *const c_void);
        if vtbl.is_null() {
            return None;
        }
        let entry = *vtbl.add(index);
        (!entry.is_null()).then_some(entry)
    }

    unsafe fn release(obj: *mut c_void) {
        if let Some(fp) = Self::vtable_entry(obj, 1) {
            let f: unsafe extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(fp);
            let _ = f(obj);
        }
    }

    unsafe fn gpu_string(gpu: *mut c_void, index: usize) -> String {
        let Some(fp) = Self::vtable_entry(gpu, index) else {
            return String::new();
        };
        let f: unsafe extern "system" fn(*mut c_void, *mut *const c_char) -> i32 =
            std::mem::transmute(fp);
        let mut p: *const c_char = std::ptr::null();
        if f(gpu, &mut p) != 0 || p.is_null() {
            return String::new();
        }
        CStr::from_ptr(p).to_string_lossy().trim().to_string()
    }

    unsafe fn support_flag(support: *mut c_void, index: usize) -> bool {
        let Some(fp) = Self::vtable_entry(support, index) else {
            return false;
        };
        let f: unsafe extern "system" fn(*mut c_void, *mut u8) -> i32 = std::mem::transmute(fp);
        let mut val = 0u8;
        f(support, &mut val) == 0 && val != 0
    }

    unsafe fn metric_f64(metrics: *mut c_void, index: usize) -> Option<f64> {
        let fp = Self::vtable_entry(metrics, index)?;
        let f: unsafe extern "system" fn(*mut c_void, *mut f64) -> i32 = std::mem::transmute(fp);
        let mut val = 0.0f64;
        (f(metrics, &mut val) == 0 && val.is_finite()).then_some(val)
    }

    unsafe fn metric_i32(metrics: *mut c_void, index: usize) -> Option<i32> {
        let fp = Self::vtable_entry(metrics, index)?;
        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 = std::mem::transmute(fp);
        let mut val = 0i32;
        (f(metrics, &mut val) == 0).then_some(val)
    }

    fn normalize_dev_id(raw: &str) -> String {
        let t = raw.trim().to_ascii_lowercase();
        let stripped = t.strip_prefix("0x").unwrap_or(&t);
        if stripped.is_empty() {
            String::new()
        } else {
            format!("0x{}", stripped.to_ascii_uppercase())
        }
    }

    fn open() -> Self {
        let mut s = Self {
            dll: None,
            terminate: None,
            initialized: false,
            started: false,
            ok: false,
            system: std::ptr::null_mut(),
            perf: std::ptr::null_mut(),
            gpus: Vec::new(),
        };
        let dll_name = if std::mem::size_of::<usize>() == 8 {
            "amdadlx64.dll"
        } else {
            "amdadlx32.dll"
        };
        unsafe {
            let Some(hmod) = load_system_dll(dll_name) else {
                return s;
            };
            s.dll = Some(hmod);

            let res = if let Some(p2) = GetProcAddress(hmod, PCSTR(b"ADLXInitialize2\0".as_ptr())) {
                let init2: AdlxInit2Fn = std::mem::transmute(p2);
                let mut mapping: *mut c_void = std::ptr::null_mut();
                init2(Self::CLIENT_VERSION, &mut s.system, &mut mapping)
            } else if let Some(p1) = GetProcAddress(hmod, PCSTR(b"ADLXInitialize\0".as_ptr())) {
                let init1: AdlxInit1Fn = std::mem::transmute(p1);
                init1(Self::CLIENT_VERSION, &mut s.system)
            } else {
                s.close();
                return s;
            };
            if !Self::is_success(res) || s.system.is_null() {
                s.close();
                return s;
            }
            s.initialized = true;
            s.terminate = GetProcAddress(hmod, PCSTR(b"ADLXTerminate\0".as_ptr()))
                .map(|p| std::mem::transmute::<_, AdlxTermFn>(p));

            // IADLXSystem::GetGPUs (vtable index 1)
            let mut gpu_list: *mut c_void = std::ptr::null_mut();
            let Some(fp_gpus) = Self::vtable_entry(s.system, 1) else {
                s.close();
                return s;
            };
            let get_gpus: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(fp_gpus);
            if get_gpus(s.system, &mut gpu_list) != 0 || gpu_list.is_null() {
                s.close();
                return s;
            }
            if let (Some(fp_beg), Some(fp_end), Some(fp_at)) = (
                Self::vtable_entry(gpu_list, 5),
                Self::vtable_entry(gpu_list, 6),
                Self::vtable_entry(gpu_list, 11),
            ) {
                let f_beg: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(fp_beg);
                let f_end: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(fp_end);
                let f_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(fp_at);
                let begin = f_beg(gpu_list);
                let end = f_end(gpu_list);
                for idx in begin..end {
                    let mut gpu: *mut c_void = std::ptr::null_mut();
                    if f_at(gpu_list, idx, &mut gpu) == 0 && !gpu.is_null() {
                        let name = Self::gpu_string(gpu, 7);
                        let device_id = Self::normalize_dev_id(&Self::gpu_string(gpu, 14));
                        s.gpus.push(AdlxGpuEntry {
                            ptr: gpu,
                            name,
                            device_id,
                            usage_supported: false,
                            gpu_power_supported: false,
                            board_power_supported: false,
                            vram_supported: false,
                        });
                    }
                }
            }
            Self::release(gpu_list);

            if s.gpus.is_empty() {
                s.close();
                return s;
            }

            // IADLXSystem::GetPerformanceMonitoringServices (vtable index 9)
            let Some(fp_perf) = Self::vtable_entry(s.system, 9) else {
                s.close();
                return s;
            };
            let get_perf: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(fp_perf);
            if get_perf(s.system, &mut s.perf) != 0 || s.perf.is_null() {
                s.close();
                return s;
            }

            // SetSamplingInterval(250 ms) (index 4) — optional hint
            if let Some(fp_int) = Self::vtable_entry(s.perf, 4) {
                let set_int: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                    std::mem::transmute(fp_int);
                let _ = set_int(s.perf, 250);
            }
            // StartPerformanceMetricsTracking (index 11)
            let Some(fp_start) = Self::vtable_entry(s.perf, 11) else {
                s.close();
                return s;
            };
            let start_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(fp_start);
            if !Self::is_success(start_fn(s.perf)) {
                s.close();
                return s;
            }
            s.started = true;

            // Query supported metrics per GPU (index 21)
            if let Some(fp_sup) = Self::vtable_entry(s.perf, 21) {
                let get_sup: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(fp_sup);
                for g in &mut s.gpus {
                    let mut sup: *mut c_void = std::ptr::null_mut();
                    if get_sup(s.perf, g.ptr, &mut sup) == 0 && !sup.is_null() {
                        g.usage_supported = Self::support_flag(sup, 3);
                        g.gpu_power_supported = Self::support_flag(sup, 8);
                        g.board_power_supported = Self::support_flag(sup, 9);
                        g.vram_supported = Self::support_flag(sup, 11);
                        Self::release(sup);
                    }
                }
            }

            s.ok = s.gpus.iter().any(|g| {
                g.usage_supported
                    || g.board_power_supported
                    || g.gpu_power_supported
                    || g.vram_supported
            });
            if s.ok {
                tracing::info!("[Tricorder] ADLX telemetry active for {} AMD GPU(s)", s.gpus.len());
            } else {
                s.close();
            }
        }
        s
    }

    fn sample(&self) -> Vec<AdlxSample> {
        if !self.ok || self.perf.is_null() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.gpus.len());
        unsafe {
            let Some(fp_cur) = Self::vtable_entry(self.perf, 18) else {
                return out;
            };
            let get_cur: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(fp_cur);
            for g in &self.gpus {
                let mut metrics: *mut c_void = std::ptr::null_mut();
                if get_cur(self.perf, g.ptr, &mut metrics) != 0 || metrics.is_null() {
                    continue;
                }
                let usage = if g.usage_supported {
                    Self::metric_f64(metrics, 4).map(|v| v.clamp(0.0, 100.0) as f32)
                } else {
                    None
                };
                let power = if g.board_power_supported {
                    Self::metric_f64(metrics, 10).map(|v| v.max(0.0) as f32)
                } else if g.gpu_power_supported {
                    Self::metric_f64(metrics, 9).map(|v| v.max(0.0) as f32)
                } else {
                    None
                };
                let vram = if g.vram_supported {
                    Self::metric_i32(metrics, 12).map(|mb| (mb.max(0) as f32) / 1024.0)
                } else {
                    None
                };
                Self::release(metrics);
                out.push(AdlxSample {
                    name: g.name.clone(),
                    device_id: g.device_id.clone(),
                    usage_percent: usage,
                    power_watts: power,
                    vram_used_gb: vram,
                });
            }
        }
        out
    }

    fn close(&mut self) {
        self.ok = false;
        unsafe {
            if self.started && !self.perf.is_null() {
                if let Some(fp_stop) = Self::vtable_entry(self.perf, 12) {
                    let stop_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                        std::mem::transmute(fp_stop);
                    let _ = stop_fn(self.perf);
                }
            }
            self.started = false;
            for g in self.gpus.drain(..) {
                Self::release(g.ptr);
            }
            if !self.perf.is_null() {
                Self::release(self.perf);
                self.perf = std::ptr::null_mut();
            }
            if self.initialized {
                if let Some(term) = self.terminate.take() {
                    let _ = term();
                }
            }
            self.initialized = false;
            self.system = std::ptr::null_mut();
            // Unload DLL so a future re-init after TDR starts from a fresh module
            // (matches AMD's ADLXHelper & System Tricorder v2.7.7).
            if let Some(hmod) = self.dll.take() {
                let _ = FreeLibrary(hmod);
            }
        }
    }
}

impl Drop for AdlxSampler {
    fn drop(&mut self) {
        self.close();
    }
}

// ── Native NVIDIA NVML C ABI FFI (`nvml.dll`) ───────────────────────────────

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct NvmlUtilization {
    gpu: u32,
    memory: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NvmlPciInfo {
    bus_id_legacy: [c_char; 16],
    domain: u32,
    bus: u32,
    device: u32,
    pci_device_id: u32,
    pci_sub_system_id: u32,
    bus_id: [c_char; 32],
}

impl Default for NvmlPciInfo {
    fn default() -> Self {
        Self {
            bus_id_legacy: [0; 16],
            domain: 0,
            bus: 0,
            device: 0,
            pci_device_id: 0,
            pci_sub_system_id: 0,
            bus_id: [0; 32],
        }
    }
}

#[derive(Clone, Debug)]
struct NvmlReading {
    usage_percent: Option<f32>,
    vram_used_gb: Option<f32>,
    vram_total_gb: Option<f32>,
    power_watts: Option<f32>,
    codec_percent: f32,
}

struct NvmlLib {
    dll: HMODULE,
    shutdown: Option<unsafe extern "C" fn() -> u32>,
    get_count: unsafe extern "C" fn(*mut u32) -> u32,
    get_handle: unsafe extern "C" fn(u32, *mut *mut c_void) -> u32,
    get_name: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, u32) -> u32>,
    get_pci: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlPciInfo) -> u32>,
    get_driver_model: Option<unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32>,
    get_util: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> u32>,
    get_mem: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> u32>,
    get_power: Option<unsafe extern "C" fn(*mut c_void, *mut u32) -> u32>,
    get_enc: Option<unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32>,
    get_dec: Option<unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32>,
}

unsafe impl Send for NvmlLib {}

impl NvmlLib {
    fn open() -> Option<Self> {
        unsafe {
            let dll = load_system_dll("nvml.dll")?;
            let init_ptr = GetProcAddress(dll, PCSTR(b"nvmlInit_v2\0".as_ptr()))
                .or_else(|| GetProcAddress(dll, PCSTR(b"nvmlInit\0".as_ptr())));
            let Some(ip) = init_ptr else {
                let _ = FreeLibrary(dll);
                return None;
            };
            let init_fn: unsafe extern "C" fn() -> u32 = std::mem::transmute(ip);
            if init_fn() != 0 {
                let _ = FreeLibrary(dll);
                return None;
            }
            let shutdown: Option<unsafe extern "C" fn() -> u32> =
                GetProcAddress(dll, PCSTR(b"nvmlShutdown\0".as_ptr()))
                    .map(|p| std::mem::transmute::<_, unsafe extern "C" fn() -> u32>(p));
            let Some(cnt_p) = GetProcAddress(dll, PCSTR(b"nvmlDeviceGetCount_v2\0".as_ptr()))
                .or_else(|| GetProcAddress(dll, PCSTR(b"nvmlDeviceGetCount\0".as_ptr())))
            else {
                if let Some(sd) = shutdown {
                    let _ = sd();
                }
                let _ = FreeLibrary(dll);
                return None;
            };
            let Some(hdl_p) =
                GetProcAddress(dll, PCSTR(b"nvmlDeviceGetHandleByIndex_v2\0".as_ptr()))
                    .or_else(|| GetProcAddress(dll, PCSTR(b"nvmlDeviceGetHandleByIndex\0".as_ptr())))
            else {
                if let Some(sd) = shutdown {
                    let _ = sd();
                }
                let _ = FreeLibrary(dll);
                return None;
            };
            Some(Self {
                dll,
                shutdown,
                get_count: std::mem::transmute(cnt_p),
                get_handle: std::mem::transmute(hdl_p),
                get_name: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetName\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
                get_pci: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetPciInfo_v3\0".as_ptr()))
                    .or_else(|| GetProcAddress(dll, PCSTR(b"nvmlDeviceGetPciInfo_v2\0".as_ptr())))
                    .map(|p| std::mem::transmute(p)),
                get_driver_model: GetProcAddress(
                    dll,
                    PCSTR(b"nvmlDeviceGetCurrentDriverModel\0".as_ptr()),
                )
                .map(|p| std::mem::transmute(p)),
                get_util: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetUtilizationRates\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
                get_mem: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetMemoryInfo\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
                get_power: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetPowerUsage\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
                get_enc: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetEncoderUtilization\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
                get_dec: GetProcAddress(dll, PCSTR(b"nvmlDeviceGetDecoderUtilization\0".as_ptr()))
                    .map(|p| std::mem::transmute(p)),
            })
        }
    }

    fn device_count(&self) -> u32 {
        let mut n = 0u32;
        if unsafe { (self.get_count)(&mut n) } == 0 {
            n
        } else {
            0
        }
    }

    fn handle(&self, idx: u32) -> Option<*mut c_void> {
        let mut h: *mut c_void = std::ptr::null_mut();
        if unsafe { (self.get_handle)(idx, &mut h) } == 0 && !h.is_null() {
            Some(h)
        } else {
            None
        }
    }

    fn name(&self, h: *mut c_void) -> String {
        let Some(f) = self.get_name else {
            return "NVIDIA GPU".to_string();
        };
        let mut buf = [0 as c_char; 96];
        if unsafe { f(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .trim()
                .to_string()
        } else {
            "NVIDIA GPU".to_string()
        }
    }

    fn device_id_hex(&self, h: *mut c_void) -> String {
        let Some(f) = self.get_pci else {
            return String::new();
        };
        let mut info = NvmlPciInfo::default();
        if unsafe { f(h, &mut info) } == 0 {
            format!("0x{:04X}", (info.pci_device_id >> 16) & 0xFFFF)
        } else {
            String::new()
        }
    }

    fn is_tcc(&self, h: *mut c_void) -> bool {
        let Some(f) = self.get_driver_model else {
            return false;
        };
        let mut cur = 0u32;
        let mut pending = 0u32;
        // NVML_DRIVER_WDM == 1 means TCC mode on Windows.
        unsafe { f(h, &mut cur, &mut pending) == 0 && cur == 1 }
    }

    fn read(&self, h: *mut c_void, include_codec: bool) -> Option<NvmlReading> {
        let mut util = NvmlUtilization::default();
        let mut mem = NvmlMemory::default();
        let ok_u = self.get_util.is_some_and(|f| unsafe { f(h, &mut util) == 0 });
        let ok_m = self.get_mem.is_some_and(|f| unsafe { f(h, &mut mem) == 0 });
        if !ok_u && !ok_m {
            return None;
        }
        let power_watts = self.get_power.and_then(|f| {
            let mut mw = 0u32;
            (unsafe { f(h, &mut mw) } == 0).then_some(mw as f32 / 1000.0)
        });
        let mut codec = 0.0f32;
        if include_codec {
            let mut enc = 0u32;
            let mut dec = 0u32;
            let mut sp = 0u32;
            if let Some(fe) = self.get_enc {
                if unsafe { fe(h, &mut enc, &mut sp) } == 0 {
                    codec = codec.max(enc as f32);
                }
            }
            if let Some(fd) = self.get_dec {
                if unsafe { fd(h, &mut dec, &mut sp) } == 0 {
                    codec = codec.max(dec as f32);
                }
            }
        }
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        Some(NvmlReading {
            usage_percent: ok_u.then(|| (util.gpu as f32).clamp(0.0, 100.0)),
            vram_used_gb: ok_m.then(|| (mem.used as f64 / GIB).max(0.0) as f32),
            vram_total_gb: ok_m.then(|| (mem.total as f64 / GIB).max(0.0) as f32),
            power_watts,
            codec_percent: codec.clamp(0.0, 100.0),
        })
    }
}

impl Drop for NvmlLib {
    fn drop(&mut self) {
        unsafe {
            if let Some(sd) = self.shutdown.take() {
                let _ = sd();
            }
            let _ = FreeLibrary(self.dll);
        }
    }
}

fn detect_nvml_tcc_gpus() -> Vec<DetectedGpu> {
    let mut out = Vec::new();
    let Some(nvml) = NvmlLib::open() else {
        return out;
    };
    let n = nvml.device_count();
    for i in 0..n {
        let Some(h) = nvml.handle(i) else {
            continue;
        };
        if !nvml.is_tcc(h) {
            continue;
        }
        let name = nvml.name(h);
        let vram_gb = nvml
            .read(h, false)
            .and_then(|r| r.vram_total_gb)
            .map(|v| round_vram_gb(v as f64))
            .filter(|&v| v >= 1.0)
            .unwrap_or(8.0);
        out.push(DetectedGpu {
            name: if name.is_empty() {
                "NVIDIA GPU".to_string()
            } else {
                name
            },
            vram_total_gb: vram_gb,
            dev_key: format!("nvml:{i}"),
            vendor: "nvidia".to_string(),
            card_dir: String::new(),
        });
    }
    out
}

// ── Public Backend Entry Points ─────────────────────────────────────────────

pub(crate) fn analyze_hardware() -> TricorderHardware {
    let cpu_brand = read_cpu_brand();
    let topology = detect_cpu_topology(&cpu_brand);
    let ram_type = detect_ram_type_smbios();

    let reg_entries = read_registry_gpu_vram_entries();
    let mut reg_by_dev: HashMap<String, Vec<f64>> = HashMap::new();
    let mut reg_by_name: HashMap<String, Vec<f64>> = HashMap::new();
    let mut reg_fallback: Vec<f64> = Vec::with_capacity(reg_entries.len());
    for (rdev, rdesc, rvram) in reg_entries {
        if !rdev.is_empty() {
            reg_by_dev.entry(rdev.to_ascii_uppercase()).or_default().push(rvram);
        }
        let nk = collapse_ws_lower(&rdesc);
        if !nk.is_empty() {
            reg_by_name.entry(nk).or_default().push(rvram);
        }
        reg_fallback.push(rvram);
    }

    let adapters = enumerate_dxgi_adapters();
    let has_igpu = adapters.iter().any(|a| a.is_igpu);
    let mut dgpus: Vec<DetectedGpu> = adapters
        .into_iter()
        .filter(|a| !a.is_igpu)
        .map(|a| {
            let vram = if a.vram_gb >= 0.5 {
                round_vram_gb(a.vram_gb)
            } else {
                let dk = a.dev_id.to_ascii_uppercase();
                let nk = collapse_ws_lower(&a.name);
                reg_by_dev
                    .get_mut(&dk)
                    .and_then(|v| (!v.is_empty()).then(|| v.remove(0)))
                    .or_else(|| {
                        reg_by_name
                            .get_mut(&nk)
                            .and_then(|v| (!v.is_empty()).then(|| v.remove(0)))
                    })
                    .or_else(|| (!reg_fallback.is_empty()).then(|| reg_fallback.remove(0)))
                    .unwrap_or(8.0)
            };
            let vendor = match a.vendor_id {
                0x1002 | 0x1022 => "amd",
                0x10DE => "nvidia",
                0x8086 => "intel",
                _ => "gpu",
            }
            .to_string();
            DetectedGpu {
                name: a.name,
                vram_total_gb: vram,
                dev_key: a.dev_id,
                vendor,
                card_dir: String::new(),
            }
        })
        .collect();

    dgpus.sort_by(|a, b| {
        b.vram_total_gb
            .partial_cmp(&a.vram_total_gb)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Append NVIDIA TCC-mode GPUs invisible to DXGI
    dgpus.extend(detect_nvml_tcc_gpus());

    if dgpus.is_empty() && !has_igpu {
        dgpus.push(DetectedGpu {
            name: "GPU".to_string(),
            vram_total_gb: reg_fallback.first().copied().unwrap_or(8.0),
            dev_key: String::new(),
            vendor: "gpu".to_string(),
            card_dir: String::new(),
        });
    }

    let drives = enumerate_physical_drives();

    TricorderHardware {
        cpu_brand,
        topology,
        ram_type,
        dgpus,
        has_igpu,
        igpu_card_dir: String::new(),
        igpu_pci_slot: String::new(),
        drives,
        supports_cpu_power_tile: true,
    }
}

fn extract_luid(inst: &str) -> Option<String> {
    let pos = inst.find("luid_")?;
    let rest = &inst[pos + 5..];
    let mut it = rest.split('_');
    let hi = it.next()?;
    let lo = it.next()?;
    if hi.starts_with("0x") && lo.starts_with("0x") {
        Some(format!("luid_{hi}_{lo}"))
    } else {
        None
    }
}

fn extract_eng_index(inst: &str) -> u32 {
    inst.find("_eng_")
        .and_then(|p| inst[p + 5..].split('_').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

fn collapse_ws_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

pub(crate) fn run_monitor_loop(
    hw: Arc<TricorderHardware>,
    latest: Arc<Mutex<Option<TricorderSample>>>,
    stop: Arc<AtomicBool>,
    fast_mode: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
) {
    raise_current_thread_priority();

    let mut cpu_sampler = WinCpuSampler::new(hw.topology.logical_cores);
    let mut pdh_gpu = PdhArraySampler::open(r"\GPU Engine(*)\Utilization Percentage");

    // Identify AMD & NVIDIA GPUs and ambiguous identical AMD PCI device IDs
    let mut amd_dev_counts: HashMap<String, usize> = HashMap::new();
    let mut has_amd = false;
    let mut has_nv_wddm = false;
    let mut has_nv_tcc = false;
    for g in &hw.dgpus {
        let nl = g.name.to_ascii_lowercase();
        if g.vendor == "amd" || nl.contains("amd") || nl.contains("radeon") {
            has_amd = true;
            if !g.dev_key.is_empty() {
                *amd_dev_counts.entry(g.dev_key.to_ascii_lowercase()).or_default() += 1;
            }
        }
        if g.dev_key.starts_with("nvml:") {
            has_nv_tcc = true;
        } else if g.vendor == "nvidia"
            || nl.contains("nvidia")
            || nl.contains("geforce")
            || nl.contains("quadro")
            || nl.contains("tesla")
        {
            has_nv_wddm = true;
        }
    }
    let ambiguous_adlx_devs: HashSet<String> = amd_dev_counts
        .into_iter()
        .filter_map(|(k, c)| (c > 1).then_some(k))
        .collect();

    // Start dedicated background sensor pollers so slow driver calls never stall 30 FPS!
    let drives_for_poller = hw.drives.clone();
    let mut disk_poller = SensorPoller::spawn(
        "disk",
        Duration::from_millis(100),
        Arc::clone(&paused),
        PdhDiskSampler::open,
        move |sampler| {
            let (agg_r, agg_w, map) = sampler.sample_map()?;
            let mut list = Vec::with_capacity(drives_for_poller.len());
            for d in &drives_for_poller {
                let (r, w) = if d.key == "all" {
                    (agg_r, agg_w)
                } else {
                    map.get(&d.key).copied().unwrap_or((0.0, 0.0))
                };
                list.push(DriveSample {
                    key: d.key.clone(),
                    label: d.label.clone(),
                    read_mbps: r,
                    write_mbps: w,
                });
            }
            Some((agg_r, agg_w, list))
        },
        |mut sampler| sampler.close(),
    );

    let mut vram_poller = SensorPoller::spawn(
        "vram",
        Duration::from_millis(500),
        Arc::clone(&paused),
        || PdhArraySampler::open(r"\GPU Adapter Memory(*)\Dedicated Usage"),
        |sampler| {
            if !sampler.ok {
                return None;
            }
            const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
            let mut out: HashMap<String, f32> = HashMap::new();
            for (inst, bytes) in sampler.sample(true) {
                if let Some(luid) = extract_luid(&inst) {
                    let gb = (bytes / GIB).max(0.0) as f32;
                    let e = out.entry(luid).or_insert(0.0);
                    *e = e.max(gb);
                }
            }
            (!out.is_empty()).then_some(out)
        },
        |mut sampler| sampler.close(),
    );

    let mut cpu_power_poller = SensorPoller::spawn(
        "cpu-pwr",
        Duration::from_millis(250),
        Arc::clone(&paused),
        || PdhArraySampler::open(r"\Energy Meter(*)\Power"),
        |sampler| {
            if !sampler.ok {
                return None;
            }
            let rows = sampler.sample(false);
            cpu_package_power_from_pdh(&rows).map(|w| w as f32)
        },
        |mut sampler| sampler.close(),
    );

    struct AdlxPollerState {
        sampler: Option<AdlxSampler>,
        last_success: Instant,
        next_retry: Instant,
    }
    let mut adlx_poller = has_amd.then(|| {
        SensorPoller::spawn(
            "adlx",
            Duration::from_millis(250),
            Arc::clone(&paused),
            || {
                let s = AdlxSampler::open();
                let now = Instant::now();
                let retry = now + Duration::from_secs(if s.ok { 5 } else { 30 });
                AdlxPollerState {
                    sampler: Some(s),
                    last_success: now,
                    next_retry: retry,
                }
            },
            |st| {
                let now = Instant::now();
                if let Some(ref s) = st.sampler {
                    if s.ok {
                        let samples = s.sample();
                        if !samples.is_empty() {
                            st.last_success = now;
                            st.next_retry = now + Duration::from_secs(5);
                            return Some(samples);
                        }
                    }
                }
                let dead = st.sampler.as_ref().is_none_or(|s| !s.ok)
                    || now.duration_since(st.last_success) >= Duration::from_secs(5);
                if dead && now >= st.next_retry {
                    if let Some(mut old) = st.sampler.take() {
                        old.close();
                    }
                    let fresh = AdlxSampler::open();
                    let ok = fresh.ok;
                    st.sampler = Some(fresh);
                    st.next_retry = now + Duration::from_secs(if ok { 5 } else { 30 });
                }
                None
            },
            |mut st| {
                if let Some(mut s) = st.sampler.take() {
                    s.close();
                }
            },
        )
    });

    struct NvmlPollerState {
        lib: Option<NvmlLib>,
        wddm_map: Vec<(usize, u32)>,     // (gpu_index, nvml_index)
        tcc_map: Vec<(String, u32)>,     // (dev_key, nvml_index)
    }
    let dgpus_for_nvml = hw.dgpus.clone();
    let mut nvml_poller = (has_nv_wddm || has_nv_tcc).then(|| {
        let interval = if has_nv_tcc {
            Duration::from_millis(66)
        } else {
            Duration::from_millis(250)
        };
        SensorPoller::spawn(
            "nvml",
            interval,
            Arc::clone(&paused),
            move || {
                let Some(lib) = NvmlLib::open() else {
                    return NvmlPollerState {
                        lib: None,
                        wddm_map: Vec::new(),
                        tcc_map: Vec::new(),
                    };
                };
                let count = lib.device_count();
                let mut records: Vec<(u32, String, String)> = Vec::new();
                for ni in 0..count {
                    if let Some(h) = lib.handle(ni) {
                        if !lib.is_tcc(h) {
                            records.push((
                                ni,
                                lib.device_id_hex(h).to_ascii_lowercase(),
                                collapse_ws_lower(&lib.name(h)),
                            ));
                        }
                    }
                }
                let mut wddm_map = Vec::new();
                let mut tcc_map = Vec::new();
                for (gi, g) in dgpus_for_nvml.iter().enumerate() {
                    if let Some(idx_s) = g.dev_key.strip_prefix("nvml:") {
                        if let Ok(ni) = idx_s.parse::<u32>() {
                            tcc_map.push((g.dev_key.clone(), ni));
                        }
                        continue;
                    }
                    let nk = collapse_ws_lower(&g.name);
                    if g.vendor != "nvidia"
                        && !nk.contains("nvidia")
                        && !nk.contains("geforce")
                        && !nk.contains("quadro")
                        && !nk.contains("tesla")
                    {
                        continue;
                    }
                    let dk = g.dev_key.to_ascii_lowercase();
                    let pos = records
                        .iter()
                        .position(|(_, did, _)| !did.is_empty() && *did == dk)
                        .or_else(|| records.iter().position(|(_, _, nm)| *nm == nk))
                        .or_else(|| (!records.is_empty()).then_some(0));
                    if let Some(p) = pos {
                        let (ni, _, _) = records.remove(p);
                        wddm_map.push((gi, ni));
                    }
                }
                if !wddm_map.is_empty() || !tcc_map.is_empty() {
                    tracing::info!(
                        "[Tricorder] NVML active (wddm={}, tcc={})",
                        wddm_map.len(),
                        tcc_map.len()
                    );
                }
                NvmlPollerState {
                    lib: Some(lib),
                    wddm_map,
                    tcc_map,
                }
            },
            |st| {
                let lib = st.lib.as_ref()?;
                let mut wddm_out: HashMap<usize, NvmlReading> = HashMap::new();
                for &(gi, ni) in &st.wddm_map {
                    if let Some(h) = lib.handle(ni) {
                        if let Some(r) = lib.read(h, false) {
                            wddm_out.insert(gi, r);
                        }
                    }
                }
                let mut tcc_out: HashMap<String, NvmlReading> = HashMap::new();
                for (dk, ni) in &st.tcc_map {
                    if let Some(h) = lib.handle(*ni) {
                        if let Some(r) = lib.read(h, true) {
                            tcc_out.insert(dk.clone(), r);
                        }
                    }
                }
                if wddm_out.is_empty() && tcc_out.is_empty() {
                    None
                } else {
                    Some((wddm_out, tcc_out))
                }
            },
            |mut st| {
                st.lib = None;
            },
        )
    });

    // DXGI LUID binding state (supports TDR recovery & identical multi-GPU setups)
    let mut luid_device_map = dxgi_luid_map();
    let mut last_dxgi_refresh = Instant::now();
    let mut luid_order: Vec<String> = Vec::new();
    let mut luid_device_id: HashMap<String, String> = HashMap::new();
    let mut igpu_luid: Option<String> = luid_device_map
        .iter()
        .find_map(|(luid, info)| info.is_igpu.then(|| luid.clone()));

    let mut seq = 0u64;
    let mut next_tick = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        if paused.load(Ordering::Relaxed) {
            sleep_interruptible(&stop, Duration::from_millis(120));
            next_tick = Instant::now();
            continue;
        }

        let now = Instant::now();
        seq += 1;

        // 1. CPU & RAM
        let (cpu_total, cpu_cores) = cpu_sampler.sample();
        let (ram_total_gb, ram_used_gb, ram_percent) = sample_ram_gb();

        // 2. Disk I/O (5s stale expiry — never leaves stale MB/s after driver stall)
        let (disk_r, disk_w, drives) = disk_poller
            .latest(Duration::from_secs(5))
            .unwrap_or_else(|| {
                (
                    0.0,
                    0.0,
                    hw.drives
                        .iter()
                        .map(|d| DriveSample {
                            key: d.key.clone(),
                            label: d.label.clone(),
                            read_mbps: 0.0,
                            write_mbps: 0.0,
                        })
                        .collect(),
                )
            });

        // 3. Cached slow driver pollers with stale expiry
        let vram_cache = vram_poller
            .latest(Duration::from_secs(5))
            .unwrap_or_default();
        let cpu_power_watts = cpu_power_poller.latest(Duration::from_secs(2));
        let adlx_cache = adlx_poller
            .as_ref()
            .and_then(|p| p.latest(Duration::from_secs(2)))
            .unwrap_or_default();
        let (nvml_wddm, nvml_tcc) = nvml_poller
            .as_ref()
            .and_then(|p| p.latest(Duration::from_secs(2)))
            .unwrap_or_default();
        let adlx_active = !adlx_cache.is_empty();
        let nvml_active = !nvml_wddm.is_empty() || !nvml_tcc.is_empty();

        // 4. Live PDH GPU Engine split (3D, Compute, Copy0, Copy1, Codec, iGPU)
        #[derive(Default)]
        struct LuidEngines {
            d3d: f32,
            compute: f32,
            c0: f32,
            c1: f32,
            codec: f32,
            used_gb: f32,
        }
        let mut luid_data: HashMap<String, LuidEngines> = HashMap::new();
        let mut igpu_pct = 0.0f32;

        if pdh_gpu.ok {
            let rows = pdh_gpu.sample(true);
            for (inst, _) in &rows {
                if let Some(luid) = extract_luid(inst) {
                    if igpu_luid.as_deref() == Some(luid.as_str()) {
                        continue;
                    }
                    luid_data.entry(luid).or_default();
                }
            }
            for (luid, used_gb) in &vram_cache {
                if igpu_luid.as_deref() == Some(luid.as_str()) {
                    continue;
                }
                let e = luid_data.entry(luid.clone()).or_default();
                e.used_gb = e.used_gb.max(*used_gb);
            }

            #[derive(Clone, Copy, PartialEq, Eq)]
            enum EngKind {
                D3d,
                Compute,
                Copy,
                Codec,
            }
            let mut eng_max: HashMap<(String, u32), (f32, EngKind)> = HashMap::new();
            for (inst, val_d) in rows {
                if val_d <= 0.0 {
                    continue;
                }
                let util = (val_d as f32).min(100.0);
                let Some(luid) = extract_luid(&inst) else {
                    continue;
                };
                if igpu_luid.as_deref() == Some(luid.as_str()) {
                    igpu_pct = igpu_pct.max(util);
                    continue;
                }
                if !luid_data.contains_key(&luid) {
                    continue;
                }
                let eng_idx = extract_eng_index(&inst);
                let eng_type = inst.split("engtype_").nth(1).unwrap_or("");
                let kind = if eng_type.starts_with("3d") || eng_type == "graphics_1" {
                    EngKind::D3d
                } else if eng_type.contains("compute") || eng_type.contains("cuda") {
                    EngKind::Compute
                } else if eng_type.contains("copy") {
                    EngKind::Copy
                } else if eng_type.contains("codec")
                    || eng_type.contains("decode")
                    || eng_type.contains("encode")
                {
                    EngKind::Codec
                } else {
                    continue;
                };
                // Sum across PIDs sharing the same `(luid, eng_idx)` (capped at 100%),
                // then take the max across distinct engines per category below.
                let entry = eng_max.entry((luid, eng_idx)).or_insert((0.0, kind));
                entry.0 = (entry.0 + util).min(100.0);
            }

            let mut copy_order: HashMap<String, Vec<u32>> = HashMap::new();
            for ((luid, ei), (_, kind)) in &eng_max {
                if *kind == EngKind::Copy {
                    let v = copy_order.entry(luid.clone()).or_default();
                    if !v.contains(ei) {
                        v.push(*ei);
                    }
                }
            }
            for v in copy_order.values_mut() {
                v.sort_unstable();
            }

            for ((luid, ei), (eu, kind)) in eng_max {
                let Some(ld) = luid_data.get_mut(&luid) else {
                    continue;
                };
                match kind {
                    EngKind::D3d => ld.d3d = ld.d3d.max(eu),
                    EngKind::Compute => ld.compute = ld.compute.max(eu),
                    EngKind::Copy => {
                        if let Some(co) = copy_order.get(&luid) {
                            if co.first() == Some(&ei) {
                                ld.c0 = ld.c0.max(eu);
                            } else if co.get(1) == Some(&ei) {
                                ld.c1 = ld.c1.max(eu);
                            }
                        }
                    }
                    EngKind::Codec => ld.codec = ld.codec.max(eu),
                }
            }
        }

        // Track stable LUID order + TDR recovery
        let mut new_luids: Vec<String> = luid_data
            .keys()
            .filter(|l| !luid_order.contains(*l))
            .cloned()
            .collect();
        new_luids.sort_by(|a, b| {
            let ua = luid_data.get(a).map_or(0.0, |x| x.used_gb);
            let ub = luid_data.get(b).map_or(0.0, |x| x.used_gb);
            ub.partial_cmp(&ua).unwrap_or(std::cmp::Ordering::Equal)
        });
        let has_unknown_luid = new_luids.iter().any(|l| !luid_device_map.contains_key(l));
        luid_order.extend(new_luids);

        if has_unknown_luid && now.duration_since(last_dxgi_refresh) >= Duration::from_secs(5) {
            last_dxgi_refresh = now;
            let refreshed = dxgi_luid_map();
            if !refreshed.is_empty() {
                if let Some(ig) = refreshed
                    .iter()
                    .find_map(|(luid, info)| info.is_igpu.then(|| luid.clone()))
                {
                    igpu_luid = Some(ig);
                }
                luid_device_map.extend(refreshed);
            }
        }

        for luid in luid_data.keys() {
            if let Some(info) = luid_device_map.get(luid) {
                luid_device_id.insert(luid.clone(), info.dev_id.clone());
            }
        }

        let mut device_to_luids: HashMap<String, Vec<String>> = HashMap::new();
        let mut bound_luids: HashSet<String> = HashSet::new();
        for luid in &luid_order {
            if !luid_data.contains_key(luid) {
                continue;
            }
            if let Some(dev) = luid_device_id.get(luid) {
                if !dev.is_empty() {
                    device_to_luids
                        .entry(dev.clone())
                        .or_default()
                        .push(luid.clone());
                    bound_luids.insert(luid.clone());
                }
            }
        }
        let mut leftover: Vec<String> = luid_order
            .iter()
            .filter(|l| luid_data.contains_key(*l) && !bound_luids.contains(*l))
            .cloned()
            .collect();

        // Prepare ADLX lookup lists
        let mut adlx_by_dev: HashMap<String, Vec<AdlxSample>> = HashMap::new();
        let mut adlx_by_name: HashMap<String, Vec<AdlxSample>> = HashMap::new();
        for s in &adlx_cache {
            let dk = s.device_id.to_ascii_lowercase();
            let nk = collapse_ws_lower(&s.name);
            if !dk.is_empty() {
                adlx_by_dev.entry(dk).or_default().push(s.clone());
            }
            if !nk.is_empty() {
                adlx_by_name.entry(nk).or_default().push(s.clone());
            }
        }

        let mut gpus = Vec::with_capacity(hw.dgpus.len());
        for (gi, g) in hw.dgpus.iter().enumerate() {
            if g.dev_key.starts_with("nvml:") {
                let r = nvml_tcc.get(&g.dev_key);
                let total_gb = r
                    .and_then(|x| x.vram_total_gb)
                    .filter(|&v| v > 0.0)
                    .unwrap_or(g.vram_total_gb as f32);
                let used_gb = r
                    .and_then(|x| x.vram_used_gb)
                    .map(|v| v.min(total_gb))
                    .unwrap_or(0.0);
                let util = r.and_then(|x| x.usage_percent).unwrap_or(0.0);
                gpus.push(GpuSample {
                    name: g.name.clone(),
                    luid: g.dev_key.clone(),
                    gpu_total_percent: util,
                    gpu_3d_percent: 0.0,
                    gpu_compute_percent: util,
                    gpu_copy0_percent: 0.0,
                    gpu_copy1_percent: 0.0,
                    gpu_codec_percent: r.map_or(0.0, |x| x.codec_percent),
                    gpu_vram_used_gb: used_gb,
                    gpu_vram_total_gb: total_gb,
                    gpu_power_watts: r.and_then(|x| x.power_watts),
                    source_note: "NVML TCC".to_string(),
                });
                continue;
            }

            let luid = device_to_luids
                .get_mut(&g.dev_key)
                .and_then(|v| (!v.is_empty()).then(|| v.remove(0)))
                .or_else(|| (!leftover.is_empty()).then(|| leftover.remove(0)))
                .unwrap_or_default();
            let ld = luid_data.get(&luid);
            let d3d = ld.map_or(0.0, |x| x.d3d);
            let compute = ld.map_or(0.0, |x| x.compute);
            let c0 = ld.map_or(0.0, |x| x.c0);
            let c1 = ld.map_or(0.0, |x| x.c1);
            let codec = ld.map_or(0.0, |x| x.codec);
            let total_gb = g.vram_total_gb as f32;
            let mut used_gb = ld.map_or(0.0, |x| x.used_gb).min(total_gb);
            let engine_total = d3d.max(compute).max(c0).max(c1).max(codec);

            let nk = collapse_ws_lower(&g.name);
            let is_amd_gpu = g.vendor == "amd" || nk.contains("amd") || nk.contains("radeon");
            let dk_low = g.dev_key.to_ascii_lowercase();
            let adlx_safe = is_amd_gpu && !ambiguous_adlx_devs.contains(&dk_low);
            let adlx_match = if adlx_safe {
                adlx_by_dev
                    .get_mut(&dk_low)
                    .and_then(|v| (!v.is_empty()).then(|| v.remove(0)))
                    .or_else(|| {
                        adlx_by_name
                            .get_mut(&nk)
                            .and_then(|v| (!v.is_empty()).then(|| v.remove(0)))
                    })
            } else {
                None
            };
            let nv_match = nvml_wddm.get(&gi);

            let (total_pct, src_note) = if let Some(u) = adlx_match.as_ref().and_then(|a| a.usage_percent) {
                (u, "ADLX + WDDM")
            } else if let Some(u) = nv_match.and_then(|nv| nv.usage_percent) {
                (u, "NVML + WDDM")
            } else {
                (engine_total, "WDDM PDH")
            };

            if let Some(dv) = adlx_match
                .as_ref()
                .and_then(|a| a.vram_used_gb)
                .or_else(|| nv_match.and_then(|n| n.vram_used_gb))
            {
                used_gb = dv.min(total_gb);
            }
            let power_watts = adlx_match
                .as_ref()
                .and_then(|a| a.power_watts)
                .or_else(|| nv_match.and_then(|n| n.power_watts));

            gpus.push(GpuSample {
                name: g.name.clone(),
                luid,
                gpu_total_percent: total_pct,
                gpu_3d_percent: d3d,
                gpu_compute_percent: compute,
                gpu_copy0_percent: c0,
                gpu_copy1_percent: c1,
                gpu_codec_percent: codec,
                gpu_vram_used_gb: used_gb,
                gpu_vram_total_gb: total_gb,
                gpu_power_watts: power_watts,
                source_note: src_note.to_string(),
            });
        }

        publish_sample(
            &latest,
            TricorderSample {
                seq,
                cpu_total_percent: cpu_total,
                cpu_cores,
                cpu_power_watts,
                ram_total_gb,
                ram_used_gb,
                ram_percent,
                gpus,
                igpu_percent: igpu_pct,
                disk_read_mbps: disk_r,
                disk_write_mbps: disk_w,
                drives,
                timestamp: Local::now(),
                adlx_active,
                nvml_active,
            },
        );

        let cadence = if fast_mode.load(Ordering::Relaxed) {
            Duration::from_micros(33_333) // 30 FPS!
        } else {
            Duration::from_millis(500)
        };
        next_tick += cadence;
        let now_after = Instant::now();
        if next_tick > now_after {
            sleep_interruptible(&stop, next_tick - now_after);
        } else {
            // Do not run a catch-up burst after saturation.
            next_tick = now_after;
        }
    }

    // Orderly teardown of background sensor threads
    disk_poller.request_stop();
    vram_poller.request_stop();
    cpu_power_poller.request_stop();
    if let Some(ref p) = adlx_poller {
        p.request_stop();
    }
    if let Some(ref p) = nvml_poller {
        p.request_stop();
    }
    let _ = disk_poller.join_timeout(Duration::from_millis(400));
    let _ = vram_poller.join_timeout(Duration::from_millis(400));
    let _ = cpu_power_poller.join_timeout(Duration::from_millis(400));
    if let Some(ref mut p) = adlx_poller {
        let _ = p.join_timeout(Duration::from_millis(600));
    }
    if let Some(ref mut p) = nvml_poller {
        let _ = p.join_timeout(Duration::from_millis(600));
    }
    pdh_gpu.close();
}
