//! Pure-Rust port of System Tricorder v2.7.9 integrated into RustyTrace OG.
//!
//! Includes:
//! - Total configuration sanitization & atomic JSON persistence (`config`)
//! - Free-form row tile layout, two-pass additive migration & dormant preservation (`layout`)
//! - Priority-tiered CPU package power & RAPL wrap-around arithmetic (`power`)
//! - Dedicated non-blocking 30 FPS telemetry & driver sensor pollers (`telemetry`)
//!   (Windows PDH GPU Engine/VRAM/Energy Meter, AMD ADLX FFI, NVIDIA NVML WDDM+TCC FFI,
//!   PDH PhysicalDisk I/O, SMBIOS DDR4/DDR5, GetLogicalProcessorInformationEx P/E + HT/SMT;
//!   Linux DRM sysfs, `/proc/*/fdinfo/*`, powercap RAPL, hwmon, NVML dlopen, `/proc/diskstats`;
//!   macOS CPU/RAM/disk fallback)
//! - Cross-platform per-user login autostart & startup-mode CLI parsing (`autostart`)
//! - Native Windows system tray integration (`tray`)
//! - Non-blocking in-app Git/update check helper (`updater`)

pub mod autostart;
pub mod config;
pub mod layout;
pub mod power;
pub mod telemetry;
pub mod tray;
pub mod updater;

pub const TRICORDER_VERSION: &str = "2.7.9";
pub const CONFIG_VERSION: &str = "1.0";
pub const ROW_BREAK: &str = "__row__";
