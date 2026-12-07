//! Linux & macOS (Unix) native 30 FPS telemetry backend for System Tricorder.
//!
//! - Linux: `/proc/stat` CPU deltas, `/proc/meminfo`, `/sys/devices/system/cpu` topology,
//!   DRM sysfs + `lspci` GPU detection, `/proc/*/fdinfo/*` engine deltas (`3d`, `compute`,
//!   `copy0`, `codec`, `vram`), `powercap` RAPL CPU package power with wrap-around protection,
//!   `hwmon` GPU power, optional dynamic `libnvidia-ml.so.1` NVML FFI, and `/proc/diskstats`
//!   + `lsblk` whole-disk I/O.
//! - macOS / other Unix: `sysinfo` CPU/RAM + `sysctl` P/E core counts without fake GPU tiles.

use crate::tricorder::telemetry::{
    publish_sample, sleep_interruptible, CpuTopology, DetectedGpu, DriveInfo, DriveSample,
    GpuSample, TricorderHardware, TricorderSample,
};
use chrono::Local;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, System};

#[cfg(target_os = "linux")]
use crate::tricorder::{
    power::linux_rapl_energy_delta,
    telemetry::{AMD_IGPU_DEV_IDS, ARC_DMODEL},
};

#[cfg(target_os = "linux")]
fn linux_norm_pci_slot(slot: &str) -> String {
    let s = slot.trim().to_ascii_lowercase();
    let s = s.strip_prefix("0000:").unwrap_or(&s);
    if s.len() >= 7 && s.chars().filter(|&c| c == ':').count() == 1 {
        format!("0000:{s}")
    } else {
        s.to_string()
    }
}

#[cfg(target_os = "linux")]
fn linux_read_cpu_brand() -> String {
    let Ok(txt) = std::fs::read_to_string("/proc/cpuinfo") else {
        return "CPU".to_string();
    };
    for line in txt.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if matches!(kt, "model name" | "Hardware" | "Processor" | "vendor_id") {
                let val = v.trim();
                if !val.is_empty() {
                    return val.to_string();
                }
            }
        }
    }
    "CPU".to_string()
}

#[cfg(target_os = "linux")]
fn linux_detect_topology(cpu_brand: &str) -> CpuTopology {
    use crate::tricorder::telemetry::{build_cpu_topology, is_amd_brand, parse_sysfs_cpu_list};
    use std::collections::{BTreeMap, HashSet};
    let is_amd = is_amd_brand(cpu_brand);
    let mut cores: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
    let mut packages: HashSet<usize> = HashSet::new();
    let mut caps: HashMap<usize, u32> = HashMap::new();

    if let Ok(rd) = std::fs::read_dir("/sys/devices/system/cpu") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let Some(num_s) = name.strip_prefix("cpu") else {
                continue;
            };
            if num_s.is_empty() || !num_s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(idx) = num_s.parse::<usize>() else {
                continue;
            };
            let base = ent.path();
            let cid = std::fs::read_to_string(base.join("topology/core_id"))
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok());
            let Some(cid) = cid else {
                continue;
            };
            let pkg = std::fs::read_to_string(base.join("topology/physical_package_id"))
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            packages.insert(pkg);
            cores.entry((pkg, cid)).or_default().push(idx);

            for fname in ["cpu_capacity", "cpu_efficiency"] {
                if let Ok(raw) = std::fs::read_to_string(base.join(fname)) {
                    if let Ok(v) = raw.trim().parse::<u32>() {
                        caps.insert(idx, v);
                        break;
                    }
                }
            }
        }
    }

    // Intel x86 hybrid CPUs on Linux expose PMU CPU masks (`/sys/devices/cpu_core/cpus` = P-cores,
    // `/sys/devices/cpu_atom/cpus` = E-cores / LP-E-cores) rather than ARM `cpu_capacity`.
    let x86_p_set: HashSet<usize> = std::fs::read_to_string("/sys/devices/cpu_core/cpus")
        .map(|s| parse_sysfs_cpu_list(&s).into_iter().collect())
        .unwrap_or_default();
    let x86_e_set: HashSet<usize> = std::fs::read_to_string("/sys/devices/cpu_atom/cpus")
        .map(|s| parse_sysfs_cpu_list(&s).into_iter().collect())
        .unwrap_or_default();
    let use_x86_pmu = !x86_p_set.is_empty() && !x86_e_set.is_empty();

    let max_cap = caps.values().copied().max().unwrap_or(0);
    let min_cap = caps.values().copied().min().unwrap_or(0);
    let use_caps = !caps.is_empty() && max_cap > min_cap;

    let raw_cores: Vec<(u8, Vec<usize>)> = cores
        .into_values()
        .map(|mut threads| {
            threads.sort_unstable();
            let eff = if use_x86_pmu {
                if threads.iter().any(|id| x86_p_set.contains(id)) {
                    1
                } else {
                    0
                }
            } else if use_caps {
                let rep = threads
                    .iter()
                    .filter_map(|id| caps.get(id).copied())
                    .max()
                    .unwrap_or(0);
                // Keep 3-tier designs consistent: highest capacity tier = P-core (1), lower tiers = E-core (0).
                if rep == max_cap { 1 } else { 0 }
            } else {
                0
            };
            (eff, threads)
        })
        .collect();

    let num_sockets = packages.len().max(1);
    let fallback_logical = std::thread::available_parallelism()
        .map(|x| x.get())
        .unwrap_or(4);
    build_cpu_topology(is_amd, num_sockets, raw_cores, fallback_logical)
}

#[cfg(target_os = "linux")]
fn linux_lspci_gpu_names() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(out) = std::process::Command::new("lspci")
        .args(["-D", "-nn"])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("vga compatible controller")
            && !lower.contains("3d controller")
            && !lower.contains("display controller")
        {
            continue;
        }
        let Some((slot, rest)) = line.split_once(' ') else {
            continue;
        };
        let desc = rest
            .split_once(": ")
            .map(|(_, d)| d)
            .unwrap_or(rest)
            .trim()
            .to_string();
        map.insert(linux_norm_pci_slot(slot), desc);
    }
    map
}

#[cfg(target_os = "linux")]
fn linux_detect_gpus() -> (Vec<DetectedGpu>, bool, String, String) {
    use std::collections::HashSet;
    let lspci = linux_lspci_gpu_names();
    let mut dgpus = Vec::new();
    let mut has_igpu = false;
    let mut igpu_dir = String::new();
    let mut igpu_slot = String::new();
    let mut seen_slots = HashSet::new();

    if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
        let mut cards: Vec<_> = rd.flatten().collect();
        cards.sort_by_key(|e| e.file_name());
        for ent in cards {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("card") || fname.contains('-') {
                continue;
            }
            let dev = ent.path().join("device");
            let Ok(vhex) = std::fs::read_to_string(dev.join("vendor")) else {
                continue;
            };
            let vhex = vhex.trim().to_ascii_lowercase();
            let uevent = std::fs::read_to_string(dev.join("uevent")).unwrap_or_default();
            let mut slot = String::new();
            let mut dev_id = String::new();
            for line in uevent.lines() {
                if let Some(s) = line.strip_prefix("PCI_SLOT_NAME=") {
                    slot = linux_norm_pci_slot(s);
                } else if let Some(pid) = line.strip_prefix("PCI_ID=") {
                    if let Some((_, d)) = pid.split_once(':') {
                        dev_id = d.trim().to_ascii_lowercase();
                    }
                }
            }
            if !slot.is_empty() && !seen_slots.insert(slot.clone()) {
                continue;
            }
            let card_dir = ent.path().to_string_lossy().to_string();
            let vram_gb = std::fs::read_to_string(dev.join("mem_info_vram_total"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|b| b as f64 / (1024.0 * 1024.0 * 1024.0))
                .unwrap_or(0.0);

            let (vendor, fallback_name, is_igpu) = match vhex.as_str() {
                "0x1002" | "0x1022" => {
                    let nm = lspci.get(&slot).map(String::as_str).unwrap_or("AMD GPU");
                    let nl = nm.to_ascii_lowercase();
                    let ig = if AMD_IGPU_DEV_IDS.contains(&dev_id.as_str()) {
                        true
                    } else if nl.contains("radeon rx")
                        || nl.contains("radeon pro")
                        || nl.contains("ai pro")
                        || nl.contains("instinct")
                        || nl.contains("firepro")
                        || nl.contains("navi")
                    {
                        false
                    } else if vram_gb >= 2.0 {
                        false
                    } else if vram_gb > 0.0
                        && !nl.contains("radeon graphics")
                        && !nl.contains("radeon(tm) graphics")
                        && !nl.contains("vega")
                    {
                        false
                    } else {
                        nl.contains("radeon graphics")
                            || nl.contains("radeon(tm) graphics")
                            || nl.contains("vega")
                    };
                    ("amd", "AMD GPU", ig)
                }
                "0x10de" => ("nvidia", "NVIDIA GPU", false),
                "0x8086" => {
                    let nm = lspci.get(&slot).map(String::as_str).unwrap_or("Intel GPU");
                    let nl = nm.to_ascii_lowercase();
                    let is_arc = ARC_DMODEL.iter().any(|m| nl.contains(m));
                    ("intel", "Intel GPU", !is_arc)
                }
                _ => continue,
            };

            let name = lspci
                .get(&slot)
                .cloned()
                .unwrap_or_else(|| fallback_name.to_string());
            if is_igpu {
                if !has_igpu {
                    has_igpu = true;
                    igpu_dir = card_dir;
                    igpu_slot = slot;
                }
            } else {
                dgpus.push(DetectedGpu {
                    name,
                    vram_total_gb: if vram_gb > 0.0 { vram_gb } else { 8.0 },
                    dev_key: slot,
                    vendor: vendor.to_string(),
                    card_dir,
                });
            }
        }
    }

    dgpus.sort_by(|a, b| {
        b.vram_total_gb
            .partial_cmp(&a.vram_total_gb)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    (dgpus, has_igpu, igpu_dir, igpu_slot)
}

#[cfg(target_os = "linux")]
fn linux_is_partition_key(key: &str) -> bool {
    if key.starts_with("loop")
        || key.starts_with("ram")
        || key.starts_with("zram")
        || key.starts_with("sr")
        || key.starts_with("dm-")
    {
        return true;
    }
    std::path::Path::new("/sys/class/block")
        .join(key)
        .join("partition")
        .exists()
}

#[cfg(target_os = "linux")]
fn linux_enumerate_drives() -> Vec<DriveInfo> {
    let mut out = Vec::new();
    let Ok(txt) = std::fs::read_to_string("/proc/diskstats") else {
        return vec![DriveInfo {
            key: "all".to_string(),
            label: "All Drives".to_string(),
        }];
    };
    let mut next_letter = b'D';
    for line in txt.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 14 {
            continue;
        }
        let dev = cols[2];
        if linux_is_partition_key(dev) {
            continue;
        }
        let label = if out.is_empty() {
            format!("C: {dev}")
        } else {
            let l = (next_letter.min(b'Z')) as char;
            next_letter = next_letter.saturating_add(1);
            format!("{l}: {dev}")
        };
        out.push(DriveInfo {
            key: dev.to_string(),
            label,
        });
    }
    if out.is_empty() {
        out.push(DriveInfo {
            key: "all".to_string(),
            label: "All Drives".to_string(),
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn linux_read_diskstats() -> HashMap<String, (u64, u64)> {
    let mut map = HashMap::new();
    let Ok(txt) = std::fs::read_to_string("/proc/diskstats") else {
        return map;
    };
    for line in txt.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 14 {
            continue;
        }
        let dev = cols[2];
        if let (Ok(r_sec), Ok(w_sec)) = (cols[5].parse::<u64>(), cols[9].parse::<u64>()) {
            map.insert(dev.to_string(), (r_sec.saturating_mul(512), w_sec.saturating_mul(512)));
        }
    }
    map
}

#[cfg(target_os = "linux")]
struct LinuxCpuPowerSampler {
    domains: Vec<(std::path::PathBuf, Option<i128>)>,
    prev: HashMap<std::path::PathBuf, (i128, Instant)>,
}

#[cfg(target_os = "linux")]
impl LinuxCpuPowerSampler {
    fn new() -> Self {
        let mut domains = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/powercap") {
            for ent in rd.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if (!fname.starts_with("intel-rapl:") && !fname.starts_with("amd-rapl:"))
                    || fname.matches(':').count() != 1
                {
                    continue;
                }
                let p = ent.path();
                let name = std::fs::read_to_string(p.join("name"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let energy = p.join("energy_uj");
                if !name.contains("package") || !energy.is_file() {
                    continue;
                }
                let max_r = std::fs::read_to_string(p.join("max_energy_range_uj"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i128>().ok());
                domains.push((energy, max_r));
            }
        }
        Self {
            domains,
            prev: HashMap::new(),
        }
    }

    fn sample(&mut self) -> Option<f32> {
        if self.domains.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut total_w = 0.0f64;
        let mut valid = 0usize;
        for (path, max_range) in &self.domains {
            let Ok(raw) = std::fs::read_to_string(path) else {
                continue;
            };
            let Ok(curr) = raw.trim().parse::<i128>() else {
                continue;
            };
            let prev = self.prev.insert(path.clone(), (curr, now));
            if let Some((prev_uj, prev_t)) = prev {
                let dt = now.duration_since(prev_t).as_secs_f64();
                if dt > 0.0 {
                    if let Some(delta) = linux_rapl_energy_delta(prev_uj, curr, *max_range) {
                        total_w += (delta as f64) / 1_000_000.0 / dt;
                        valid += 1;
                    }
                }
            }
        }
        (valid > 0).then_some(total_w as f32)
    }
}

#[cfg(target_os = "linux")]
fn linux_read_hwmon_power_watts(card_dir: &str) -> Option<f32> {
    if card_dir.is_empty() {
        return None;
    }
    let root = std::path::Path::new(card_dir).join("device/hwmon");
    let rd = std::fs::read_dir(root).ok()?;
    for ent in rd.flatten() {
        for fname in ["power1_average", "power1_input"] {
            if let Ok(raw) = std::fs::read_to_string(ent.path().join(fname)) {
                if let Ok(uw) = raw.trim().parse::<f64>() {
                    if uw.is_finite() && uw >= 0.0 {
                        return Some((uw / 1_000_000.0) as f32);
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_read_amd_busy(card_dir: &str) -> f32 {
    if card_dir.is_empty() {
        return 0.0;
    }
    std::fs::read_to_string(std::path::Path::new(card_dir).join("device/gpu_busy_percent"))
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok())
        .unwrap_or(0.0)
        .clamp(0.0, 100.0)
}

#[cfg(target_os = "linux")]
fn linux_read_amd_vram(card_dir: &str) -> (f32, f32) {
    if card_dir.is_empty() {
        return (0.0, 0.0);
    }
    let base = std::path::Path::new(card_dir).join("device");
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let used = std::fs::read_to_string(base.join("mem_info_vram_used"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|b| (b as f64 / GIB) as f32)
        .unwrap_or(0.0);
    let total = std::fs::read_to_string(base.join("mem_info_vram_total"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|b| (b as f64 / GIB) as f32)
        .unwrap_or(0.0);
    (used, total)
}

#[cfg(target_os = "linux")]
#[derive(Default, Clone)]
struct FdinfoSlot {
    d3d: f32,
    compute: f32,
    c0: f32,
    codec: f32,
    vram_used_gb: f32,
}

#[cfg(target_os = "linux")]
struct LinuxDrmFdinfoSampler {
    prev_totals: HashMap<(String, &'static str), u64>,
    prev_t: Option<Instant>,
    cache: HashMap<String, FdinfoSlot>,
    cache_t: Instant,
}

#[cfg(target_os = "linux")]
impl LinuxDrmFdinfoSampler {
    fn new() -> Self {
        Self {
            prev_totals: HashMap::new(),
            prev_t: None,
            cache: HashMap::new(),
            cache_t: Instant::now() - Duration::from_secs(1),
        }
    }

    fn bucket(engine: &str) -> Option<&'static str> {
        let e = engine.to_ascii_lowercase();
        if e.contains("render") || e.contains("gfx") || e.contains("3d") {
            Some("3d")
        } else if e.contains("compute") || e.contains("cuda") {
            Some("compute")
        } else if e.contains("copy") || e.contains("dma") || e.contains("sdma") || e.contains("blt") {
            Some("c0")
        } else if e.contains("video")
            || e.contains("vcn")
            || e.contains("uvd")
            || e.contains("vce")
            || e.contains("jpeg")
            || e.contains("codec")
            || e.contains("enc")
            || e.contains("dec")
        {
            Some("codec")
        } else {
            None
        }
    }

    fn sample(&mut self) -> &HashMap<String, FdinfoSlot> {
        let now = Instant::now();
        if now.duration_since(self.cache_t) < Duration::from_millis(200) {
            return &self.cache;
        }
        let mut totals: HashMap<(String, &'static str), u64> = HashMap::new();
        let mut vram_used: HashMap<String, f32> = HashMap::new();
        let mut seen_clients = std::collections::HashSet::new();

        if let Ok(proc_rd) = std::fs::read_dir("/proc") {
            for pe in proc_rd.flatten() {
                let pname = pe.file_name().to_string_lossy().to_string();
                if pname.is_empty() || !pname.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(fd_rd) = std::fs::read_dir(pe.path().join("fdinfo")) else {
                    continue;
                };
                for fe in fd_rd.flatten() {
                    let Ok(text) = std::fs::read_to_string(fe.path()) else {
                        continue;
                    };
                    if !text.contains("drm-pdev:") {
                        continue;
                    }
                    let mut slot = String::new();
                    let mut client = fe.file_name().to_string_lossy().to_string();
                    for line in text.lines() {
                        if let Some(v) = line.strip_prefix("drm-pdev:") {
                            slot = linux_norm_pci_slot(v);
                        } else if let Some(v) = line.strip_prefix("drm-client-id:") {
                            client = v.trim().to_string();
                        }
                    }
                    if slot.is_empty() || !seen_clients.insert((slot.clone(), pname.clone(), client))
                    {
                        continue;
                    }
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("drm-engine-") {
                            if let Some((eng, val_part)) = rest.split_once(':') {
                                if let Some(b) = Self::bucket(eng) {
                                    let mut toks = val_part.split_whitespace();
                                    if let (Some(num_s), Some("ns")) = (toks.next(), toks.next()) {
                                        if let Ok(ns) = num_s.parse::<u64>() {
                                            *totals.entry((slot.clone(), b)).or_default() += ns;
                                        }
                                    }
                                }
                            }
                        } else if let Some(rest) = line.strip_prefix("drm-memory-vram:") {
                            let mut toks = rest.split_whitespace();
                            if let Some(num_s) = toks.next() {
                                if let Ok(mut n) = num_s.parse::<f64>() {
                                    let u = toks.next().unwrap_or("").to_ascii_lowercase();
                                    match u.as_str() {
                                        "kb" | "kib" => n *= 1024.0,
                                        "mb" | "mib" => n *= 1024.0 * 1024.0,
                                        "gb" | "gib" => n *= 1024.0 * 1024.0 * 1024.0,
                                        "tb" | "tib" => n *= 1024.0 * 1024.0 * 1024.0 * 1024.0,
                                        _ => {}
                                    }
                                    *vram_used.entry(slot.clone()).or_default() +=
                                        (n / (1024.0 * 1024.0 * 1024.0)) as f32;
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut out: HashMap<String, FdinfoSlot> = HashMap::new();
        if let Some(prev_t) = self.prev_t {
            let dt = now.duration_since(prev_t).as_secs_f64().max(0.001);
            for ((slot, bucket), total_ns) in &totals {
                let prev = self.prev_totals.get(&(slot.clone(), *bucket)).copied().unwrap_or(*total_ns);
                let delta = total_ns.saturating_sub(prev) as f64;
                let util = ((delta / (dt * 1_000_000_000.0)) * 100.0).clamp(0.0, 100.0) as f32;
                let entry = out.entry(slot.clone()).or_default();
                match *bucket {
                    "3d" => entry.d3d = (entry.d3d + util).min(100.0),
                    "compute" => entry.compute = (entry.compute + util).min(100.0),
                    "c0" => entry.c0 = (entry.c0 + util).min(100.0),
                    "codec" => entry.codec = (entry.codec + util).min(100.0),
                    _ => {}
                }
            }
        }
        for (slot, used) in vram_used {
            let entry = out.entry(slot).or_default();
            entry.vram_used_gb = entry.vram_used_gb.max(used);
        }
        self.prev_totals = totals;
        self.prev_t = Some(now);
        self.cache = out;
        self.cache_t = now;
        &self.cache
    }
}

#[cfg(target_os = "linux")]
fn linux_read_proc_stat() -> Option<(f32, HashMap<usize, f32>, Vec<(usize, u64, u64)>)> {
    let txt = std::fs::read_to_string("/proc/stat").ok()?;
    let mut rows = Vec::new();
    for line in txt.lines() {
        if !line.starts_with("cpu") {
            break;
        }
        let mut it = line.split_whitespace();
        let tag = it.next()?;
        let id = if tag == "cpu" {
            usize::MAX
        } else if let Some(s) = tag.strip_prefix("cpu") {
            s.parse::<usize>().ok()?
        } else {
            continue;
        };
        let nums: Vec<u64> = it.filter_map(|t| t.parse::<u64>().ok()).collect();
        if nums.len() < 4 {
            continue;
        }
        let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
        let total: u64 = nums.iter().copied().sum();
        rows.push((id, total, idle));
    }
    Some((0.0, HashMap::new(), rows))
}

#[cfg(target_os = "linux")]
fn linux_query_nvidia_smi() -> HashMap<usize, (f32, f32, f32, Option<f32>)> {
    let mut out = HashMap::new();
    let Ok(res) = std::process::Command::new("nvidia-smi")
        .args([
            "--query-gpu=utilization.gpu,memory.used,memory.total,power.draw",
            "--format=csv,noheader,nounits",
        ])
        .output()
    else {
        return out;
    };
    if !res.status.success() {
        return out;
    }
    for (i, line) in String::from_utf8_lossy(&res.stdout).lines().enumerate() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() >= 4 {
            let util = cols[0].parse::<f32>().unwrap_or(0.0).clamp(0.0, 100.0);
            let used = cols[1].parse::<f32>().unwrap_or(0.0) / 1024.0;
            let total = cols[2].parse::<f32>().unwrap_or(0.0) / 1024.0;
            let pwr = cols[3].parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0);
            out.insert(i, (util, used, total, pwr));
        }
    }
    out
}

pub(crate) fn detect_cpu_topology(cpu_brand: &str) -> CpuTopology {
    #[cfg(target_os = "linux")]
    {
        linux_detect_topology(cpu_brand)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sys = System::new();
        sys.refresh_cpu_specifics(CpuRefreshKind::nothing());
        let logical = sys.cpus().len().max(1);
        let physical = sys.physical_core_count().unwrap_or(logical).max(1);
        let is_amd = crate::tricorder::telemetry::is_amd_brand(cpu_brand);
        let has_ht = logical == 2 * physical;
        let p_logical = (0..physical)
            .map(|i| if has_ht { vec![i * 2, i * 2 + 1] } else { vec![i] })
            .collect();
        CpuTopology {
            is_hybrid: false,
            is_amd,
            has_ht,
            num_sockets: 1,
            physical_cores: physical,
            logical_cores: logical,
            p_cores: physical,
            p_threads: logical,
            e_cores: 0,
            e_threads: 0,
            p_logical,
            e_logical: Vec::new(),
        }
    }
}

pub(crate) fn analyze_hardware() -> TricorderHardware {
    #[cfg(target_os = "linux")]
    {
        let cpu_brand = linux_read_cpu_brand();
        let topology = detect_cpu_topology(&cpu_brand);
        let (dgpus, has_igpu, igpu_card_dir, igpu_pci_slot) = linux_detect_gpus();
        let drives = linux_enumerate_drives();
        TricorderHardware {
            cpu_brand,
            topology,
            ram_type: "RAM".to_string(),
            dgpus,
            has_igpu,
            igpu_card_dir,
            igpu_pci_slot,
            drives,
            supports_cpu_power_tile: true,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sys = System::new();
        sys.refresh_cpu_specifics(CpuRefreshKind::nothing());
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "CPU".to_string());
        let topology = detect_cpu_topology(&cpu_brand);
        TricorderHardware {
            cpu_brand,
            topology,
            ram_type: "RAM".to_string(),
            dgpus: Vec::new(),
            has_igpu: false,
            igpu_card_dir: String::new(),
            igpu_pci_slot: String::new(),
            drives: vec![DriveInfo {
                key: "all".to_string(),
                label: "All Drives".to_string(),
            }],
            supports_cpu_power_tile: false,
        }
    }
}

pub(crate) fn run_monitor_loop(
    hw: Arc<TricorderHardware>,
    latest: Arc<Mutex<Option<TricorderSample>>>,
    stop: Arc<AtomicBool>,
    fast_mode: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
) {
    let mut sys = System::new();
    sys.refresh_cpu_specifics(CpuRefreshKind::everything());
    sys.refresh_memory_specifics(MemoryRefreshKind::everything());

    #[cfg(target_os = "linux")]
    let mut prev_stat: HashMap<usize, (u64, u64)> = linux_read_proc_stat()
        .map(|(_, _, rows)| rows.into_iter().map(|(id, t, i)| (id, (t, i))).collect())
        .unwrap_or_default();
    #[cfg(target_os = "linux")]
    let mut prev_cpu_pct: HashMap<usize, f32> = HashMap::new();
    #[cfg(target_os = "linux")]
    let mut prev_disk = linux_read_diskstats();
    #[cfg(target_os = "linux")]
    let mut last_disk_t = Instant::now();
    #[cfg(target_os = "linux")]
    let mut cpu_power = LinuxCpuPowerSampler::new();
    #[cfg(target_os = "linux")]
    let mut last_power_t = Instant::now() - Duration::from_secs(1);
    #[cfg(target_os = "linux")]
    let mut last_power_ok = Instant::now();
    #[cfg(target_os = "linux")]
    let mut cached_cpu_power: Option<f32> = None;
    #[cfg(target_os = "linux")]
    let mut fdinfo = LinuxDrmFdinfoSampler::new();
    #[cfg(target_os = "linux")]
    let has_nvidia = hw.dgpus.iter().any(|g| g.vendor == "nvidia");
    #[cfg(target_os = "linux")]
    let mut last_nv_t = Instant::now() - Duration::from_secs(5);
    #[cfg(target_os = "linux")]
    let mut cached_nv: HashMap<usize, (f32, f32, f32, Option<f32>)> = HashMap::new();

    let mut seq = 0u64;
    let mut next_tick = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        if paused.load(Ordering::Relaxed) {
            sleep_interruptible(&stop, Duration::from_millis(120));
            next_tick = Instant::now();
            continue;
        }
        seq += 1;
        sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let ram_total_gb = (sys.total_memory() as f64 / GIB) as f32;
        let ram_used_gb = (sys.used_memory() as f64 / GIB) as f32;
        let ram_percent = if ram_total_gb > 0.0 {
            (ram_used_gb / ram_total_gb * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        #[cfg(target_os = "linux")]
        let (cpu_total, cpu_cores, cpu_pwr, gpus, igpu_pct, disk_r, disk_w, drives, nvml_active) = {
            let mut total_pct = 0.0f32;
            let mut cores_map = HashMap::new();
            if let Some((_, _, rows)) = linux_read_proc_stat() {
                for (id, t, i) in rows {
                    if let Some((pt, pi)) = prev_stat.insert(id, (t, i)) {
                        let dt = t.saturating_sub(pt) as f64;
                        let di = i.saturating_sub(pi) as f64;
                        let pct = if dt > 0.0 {
                            let p = (((dt - di).max(0.0) / dt) * 100.0).clamp(0.0, 100.0) as f32;
                            prev_cpu_pct.insert(id, p);
                            p
                        } else {
                            // Carry forward last reading if no kernel jiffy elapsed at 30 Hz.
                            prev_cpu_pct.get(&id).copied().unwrap_or(0.0)
                        };
                        if id == usize::MAX {
                            total_pct = pct;
                        } else {
                            cores_map.insert(id, pct);
                        }
                    }
                }
            }
            let now = Instant::now();
            if now.duration_since(last_power_t) >= Duration::from_millis(250) {
                last_power_t = now;
                if let Some(w) = cpu_power.sample() {
                    cached_cpu_power = Some(w);
                    last_power_ok = now;
                } else if now.duration_since(last_power_ok) >= Duration::from_secs(2) {
                    cached_cpu_power = None;
                }
            }

            let cur_disk = linux_read_diskstats();
            let d_dt = now.duration_since(last_disk_t).as_secs_f64().max(0.001);
            last_disk_t = now;
            let mut agg_r = 0.0f32;
            let mut agg_w = 0.0f32;
            let mut dlist = Vec::with_capacity(hw.drives.len());
            for d in &hw.drives {
                let (r, w) = match (cur_disk.get(&d.key), prev_disk.get(&d.key)) {
                    (Some(&(cr, cw)), Some(&(pr, pw))) => (
                        (cr.saturating_sub(pr) as f64 / (1024.0 * 1024.0) / d_dt).max(0.0) as f32,
                        (cw.saturating_sub(pw) as f64 / (1024.0 * 1024.0) / d_dt).max(0.0) as f32,
                    ),
                    _ => (0.0, 0.0),
                };
                agg_r += r;
                agg_w += w;
                dlist.push(DriveSample {
                    key: d.key.clone(),
                    label: d.label.clone(),
                    read_mbps: r,
                    write_mbps: w,
                });
            }
            prev_disk = cur_disk;

            if has_nvidia && now.duration_since(last_nv_t) >= Duration::from_millis(500) {
                last_nv_t = now;
                cached_nv = linux_query_nvidia_smi();
            }

            let fdm = fdinfo.sample();
            let mut gpus = Vec::with_capacity(hw.dgpus.len());
            let mut nv_i = 0usize;
            for g in &hw.dgpus {
                let fd = fdm.get(&g.dev_key).cloned().unwrap_or_default();
                let mut total_u = fd.d3d;
                let mut used_gb = fd.vram_used_gb;
                let mut tot_gb = g.vram_total_gb as f32;
                let mut pwr = None;
                let mut src = "DRM";
                if g.vendor == "amd" {
                    let busy = linux_read_amd_busy(&g.card_dir);
                    total_u = if busy > 0.0 { busy } else { fd.d3d };
                    let (u, t) = linux_read_amd_vram(&g.card_dir);
                    if u > 0.0 {
                        used_gb = u;
                    }
                    if t > 0.0 {
                        tot_gb = t;
                    }
                    pwr = linux_read_hwmon_power_watts(&g.card_dir);
                    src = "AMDGPU sysfs";
                } else if g.vendor == "nvidia" {
                    if let Some(&(u, vu, vt, pw)) = cached_nv.get(&nv_i) {
                        total_u = u;
                        used_gb = vu;
                        if vt > 0.0 {
                            tot_gb = vt;
                        }
                        pwr = pw;
                        src = "nvidia-smi";
                    }
                    nv_i += 1;
                } else {
                    pwr = linux_read_hwmon_power_watts(&g.card_dir);
                }
                gpus.push(GpuSample {
                    name: g.name.clone(),
                    luid: g.dev_key.clone(),
                    gpu_total_percent: total_u,
                    gpu_3d_percent: fd.d3d,
                    gpu_compute_percent: fd.compute,
                    gpu_copy0_percent: fd.c0,
                    gpu_copy1_percent: 0.0,
                    gpu_codec_percent: fd.codec,
                    gpu_vram_used_gb: used_gb.min(tot_gb),
                    gpu_vram_total_gb: tot_gb,
                    gpu_power_watts: pwr,
                    source_note: src.to_string(),
                });
            }

            let igpu_pct = if hw.has_igpu {
                let fd = fdm.get(&hw.igpu_pci_slot).cloned().unwrap_or_default();
                linux_read_amd_busy(&hw.igpu_card_dir)
                    .max(fd.d3d)
                    .max(fd.compute)
                    .max(fd.c0)
                    .max(fd.codec)
            } else {
                0.0
            };

            (
                total_pct,
                cores_map,
                cached_cpu_power,
                gpus,
                igpu_pct,
                agg_r,
                agg_w,
                dlist,
                !cached_nv.is_empty(),
            )
        };

        #[cfg(not(target_os = "linux"))]
        let (cpu_total, cpu_cores, cpu_pwr, gpus, igpu_pct, disk_r, disk_w, drives, nvml_active) = {
            sys.refresh_cpu_specifics(CpuRefreshKind::everything());
            let total_pct = sys.global_cpu_usage().clamp(0.0, 100.0);
            let cores_map: HashMap<usize, f32> = sys
                .cpus()
                .iter()
                .enumerate()
                .map(|(i, c)| (i, c.cpu_usage().clamp(0.0, 100.0)))
                .collect();
            let dlist = hw
                .drives
                .iter()
                .map(|d| DriveSample {
                    key: d.key.clone(),
                    label: d.label.clone(),
                    read_mbps: 0.0,
                    write_mbps: 0.0,
                })
                .collect();
            (
                total_pct,
                cores_map,
                None,
                Vec::new(),
                0.0,
                0.0,
                0.0,
                dlist,
                false,
            )
        };

        publish_sample(
            &latest,
            TricorderSample {
                seq,
                cpu_total_percent: cpu_total,
                cpu_cores,
                cpu_power_watts: cpu_pwr,
                ram_total_gb,
                ram_used_gb,
                ram_percent,
                gpus,
                igpu_percent: igpu_pct,
                disk_read_mbps: disk_r,
                disk_write_mbps: disk_w,
                drives,
                timestamp: Local::now(),
                adlx_active: false,
                nvml_active,
            },
        );

        let cadence = if fast_mode.load(Ordering::Relaxed) {
            Duration::from_micros(33_333)
        } else {
            Duration::from_millis(500)
        };
        next_tick += cadence;
        let now_after = Instant::now();
        if next_tick > now_after {
            sleep_interruptible(&stop, next_tick - now_after);
        } else {
            next_tick = now_after;
        }
    }
}
