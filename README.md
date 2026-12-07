<p align="center">
  <img src="assets/rustytrace.png" alt="RustyTrace logo" width="96" height="96" />
</p>

<h1 align="center">RustyTrace</h1>

<p align="center">
  <strong>Cross-platform network monitor, per-app/per-IP kernel firewall, task manager, and 30 FPS hardware dashboard written in Rust with <code>egui</code>.</strong>
</p>

<p align="center">
  <a href="https://github.com/DaWasteh/RustyTrace/releases/latest"><img src="https://img.shields.io/badge/version-1.1.5-4da3ff?style=flat-square" alt="Version 1.1.5" /></a>
  <a href="https://github.com/DaWasteh/RustyTrace/actions/workflows/ci.yml"><img src="https://github.com/DaWasteh/RustyTrace/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/DaWasteh/RustyTrace/actions/workflows/release.yml"><img src="https://github.com/DaWasteh/RustyTrace/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square" alt="Platform: Windows | Linux | macOS" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/tricorder-light.png" />
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tricorder-dark.png" />
    <img src="docs/screenshots/tricorder-dark.png" alt="RustyTrace System Tricorder — 30 FPS live hardware dashboard" width="100%" />
  </picture>
</p>

---

## Overview

RustyTrace combines three native tools in one executable (`eframe` / `egui` — Vulkan via `wgpu` on Windows with automatic OpenGL/`glow` fallback; `glow` on Linux and macOS):

1. **Network Monitor & Kernel Firewall** — live TCP/UDP (IPv4 & IPv6) socket tracking, interactive App-to-Destination traffic graph, OS DNS cache inspection, domain suffix/regex matching, and kernel-enforced permanent or temporary (TTL) per-app/per-IP blocking.
2. **System Tricorder (`Ctrl+T`)** — integrated Rust port of [System Tricorder](https://github.com/DaWasteh/System-Tricorder) with 30 FPS hardware tiles on dedicated non-blocking sensor threads, AMD ADLX & NVIDIA NVML FFI, CPU/GPU power draw, SMBIOS DDR4/DDR5 detection, per-drive I/O, drag-and-drop row layout, custom RGB/HEX tile colors, system tray, and per-user autostart.
3. **System Monitor** — task manager across 14 views with persistent process identity `(pid, start_time)`, P/E-core topology, performance oscilloscopes with logarithmic peak-preserving time axis, Flight Recorder history replay, App History, Services, Startup Apps, Storage/SMART with interactive disk treemap, Users & Installed Apps, and built-in hardware benchmarks.

### Platform Support

| Platform | Firewall Engine | Network Telemetry | System & Tricorder Telemetry |
|---|---|---|---|
| **Windows 10/11** | User-mode **WFP** (`fwpuclnt.dll`, per-app `ALE_APP_ID`, IPv4/IPv6/CIDR, port/protocol, persistent & dynamic TTL sessions) + `SetTcpEntry` socket kill | **ETW** `Microsoft-Windows-Kernel-Network`, **TCP EStats** (bytes & RTT), IP Helper | DXGI + PDH Multi-GPU; **AMD ADLX** & **NVIDIA NVML** (WDDM/TCC); PDH Energy Meter CPU power; SMBIOS DDR4/DDR5; PDH `PhysicalDisk` I/O; hybrid P/E & HT/SMT topology; SCM Services; `StartupApproved`; WTS Users; SMART; native `Shell_NotifyIconW` tray & DWM titlebar theme |
| **Linux** | **nftables** (`inet rustytrace`) + **cgroup v2** per-app scoping + `ss -K` | `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/<pid>/fd`, `ss -tinH` (`tcp_info`) | `/proc/stat`, `/proc/meminfo`, DRM sysfs, `/proc/*/fdinfo/*`, `nvidia-smi`, `hwmon`, `powercap` RAPL, `/proc/diskstats`, `cpu_capacity`, `systemd`, XDG autostart, `dpkg-query`, `smartctl` |
| **macOS** | **pfctl** anchor (`com.rustytrace`, host-wide IP/port scope) | `lsof -i -n -P` | `sysinfo`, `sysctl` P/E cores, `system_profiler`, `launchctl`, `LaunchAgents`, `/Applications` |

---

## Screenshots

### Network Monitor & Kernel Firewall

| Dashboard (`Obsidian Dark`) | Interactive Traffic Graph |
| :---: | :---: |
| [![Dashboard](docs/screenshots/dashboard-dark.png)](docs/screenshots/dashboard-dark.png) | [![Traffic Graph](docs/screenshots/traffic-graph.png)](docs/screenshots/traffic-graph.png) |

| Live Connections & DNS | Create Firewall Rule (WFP / nftables / pf) |
| :---: | :---: |
| [![Connections](docs/screenshots/connections.png)](docs/screenshots/connections.png) | [![Firewall Rules](docs/screenshots/firewall-rules.png)](docs/screenshots/firewall-rules.png) |

### System Tricorder (`Ctrl+T` · 30 FPS)

| Dark Mode | Light Mode |
| :---: | :---: |
| [![System Tricorder Dark](docs/screenshots/tricorder-dark.png)](docs/screenshots/tricorder-dark.png) | [![System Tricorder Light](docs/screenshots/tricorder-light.png)](docs/screenshots/tricorder-light.png) |

### System Monitor & Task Manager

| Performance — CPU & P/E-Core Grid | Performance — Memory Composition |
| :---: | :---: |
| [![Performance CPU](docs/screenshots/performance-cpu.png)](docs/screenshots/performance-cpu.png) | [![Performance Memory](docs/screenshots/performance-memory.png)](docs/screenshots/performance-memory.png) |

| Performance — 4-Quadrant GPU & VRAM | Processes, Inspector & CPU Affinity / SMT |
| :---: | :---: |
| [![Performance GPU](docs/screenshots/performance-gpu.png)](docs/screenshots/performance-gpu.png) | [![Processes and CPU Affinity](docs/screenshots/processes-affinity.png)](docs/screenshots/processes-affinity.png) |

| Flight Recorder Replay & Bookmarks | Delayed Autostart Sequence |
| :---: | :---: |
| [![Flight Recorder](docs/screenshots/flight-recorder.png)](docs/screenshots/flight-recorder.png) | [![Delayed Autostart Sequence](docs/screenshots/startup-sequence.png)](docs/screenshots/startup-sequence.png) |

<details>
<summary>More built-in themes (Daylight Light &amp; Phosphor Green CRT)</summary>

| Daylight Light | Phosphor Green (CRT) |
| :---: | :---: |
| [![Dashboard Daylight Light](docs/screenshots/dashboard-light.png)](docs/screenshots/dashboard-light.png) | [![Dashboard Phosphor Green CRT](docs/screenshots/dashboard-phosphor.png)](docs/screenshots/dashboard-phosphor.png) |

</details>

---

## Features

### Network Monitoring & Kernel Firewall
- **Dashboard (`Ctrl+1`)** — CPU, RAM, GPU, Network Tx/Rx, active connections (`↑out ↓in · listen`), and block-rule KPIs, dual live oscilloscopes, top talkers, top destinations with 1-click Permanent/Temporary block, and live firewall event feed.
- **Traffic Graph (`Ctrl+2`)** — draggable and zoomable App-to-Destination (IP/Domain or Provider) map in **Columns** or **Radial** layout, NIC adapter filter, multi-term search, animated packet-flow pulses (with reverse-animated amber pulses for inbound traffic), dashed red blocked edges, click inspector with 1-click block, multi-app bandwidth timeline, and protocol/provider charts.
- **Connections & DNS (`Ctrl+3`)** — live TCP/UDP (IPv4 & IPv6) table with Flat / By App / By IP grouping, `LISTEN`-matched inbound/outbound direction filter, port-to-service names, NIC adapter filter, `External only`, `DoH/Direct` security tags, duplicate collapse (`×N`), right-click context menu, side **Connection Detail Inspector** drawer (click-to-copy fields, DNS aliases, live async Traceroute, `Go to Process`, `Rule #N`, click-only `ipinfo.io` link), `.rtrace` save & interactive offline replay, OS DNS cache (TTL, record type, CNAME alias chains, offline Observation Log + CSV export), and interactive Domain Pattern Matcher (`=exact`, suffix, strict `*.wildcard`, `/regex/flags`).
- **Firewall Rules (`Ctrl+4`)** — per-app + IP/CIDR, per-app + domain (`=exact`, suffix, strict subdomain `*.wildcard`, `/regex/flags`), entire app, or global IP/domain rules; port and port-range; TCP/UDP/ICMP/ANY; Outbound/Inbound/Both; permanent or temporary (TTL countdown bar, `+15m`, `Make Perm`, automatic expiry). Includes priority reordering (`▲`/`▼`), conflict & shadowing warnings (`CONFLICT` / `SHADOWED`), per-rule session hit counters, collapsible **What-If Rule Simulator**, TOML/JSON backup export & import, local blocklist import (`hosts`, Adblock `||domain^` / `@@||allow^`, plain domains, IP/CIDR), and built-in offline presets (DoH, DoT, non-LAN SMB, Telnet). Enforcement badges show actual kernel status (`WFP PERM`, `WFP TEMP`, `NFT APP`, `HOST IP`, `NEEDS ADMIN`, `WAIT APP`, `WAIT DNS`).

### System Tricorder (`Ctrl+T`)
- **Non-Blocking Sensor Threads** — driver-backed sensors (ADLX, NVML, Energy Meter, GPU memory, physical disk I/O) run on dedicated pollers with stale-data expiry (`2 s` / `5 s`) so a slow driver cannot stall the UI. Polling automatically drops to low overhead on other tabs and pauses while hidden in the tray.
- **Scale-to-Fit Grid & Focus Mode (`Esc`)** — fits active tile rows and CPU thread topology inside the viewport down to `640×360`. Focus Mode hides the sidebar, top bar, and status bar.
- **Independent Theme Mode** — switch between `Dark`, `Light`, and `App Theme` directly in the Tricorder header with native Windows DWM titlebar synchronization. Custom RGB/HEX tile colors are saved as-is and automatically adjusted for contrast when rendered.
- **Multi-Style Graphs & Time Windows** — 10 vector graph styles (default: `Tricorder Classic`) and 5 timestamp-accurate windows (`3s` @ 30 FPS, `30s`, `120s`, `5m`, and `Log (Session)` peak-preserving logarithmic timeline) with hover crosshairs showing `Avg` and `Peak` on compressed buckets.
- **System Tray, Elevated Login Autostart & Chrome-Style About / Updater** — configure in the top-right **Settings** window (`General` / `About & Updates`) or click the version indicator in the status bar: `minimize_to_tray`, `close_to_tray`, per-user login autostart (`Windows HKCU\...\Run`, Linux XDG `.desktop`, macOS `LaunchAgents`), or on **Windows** an optional **elevated login autostart** via the official Windows Task Scheduler (`\RustyTrace`, `LogonTrigger` + `RunLevel = HighestAvailable`, one-time UAC confirmation at setup, no UAC prompt on subsequent sign-ins; pair with System Tray to reopen elevated anytime without UAC). Supports start mode (`Normal`, `Maximized`, `Minimized`), optional startup delay (`--delay <secs>`, `0–600 s`), optional `--view tricorder`, and `~/.tricorder_layout.json` import/export. **About & Updates** auto-checks GitHub Releases on open, downloads and **SHA-256 verifies** the matching platform archive (`SHA256SUMS.txt`), smoke-tests `--help`, swaps the binary with rollback backup, and offers a 1-click **Relaunch** (or `Git Pull & Rebuild` inside a local Git checkout).

#### Monitored Tiles

| Tile | Metric | Data Source |
|---|---|---|
| `CPU Total` | Total CPU utilization (`%`) | Windows `NtQuerySystemInformation` · Linux `/proc/stat` · macOS `sysinfo` |
| `CPU · Power` | CPU package power (`W`; `N/A` if unavailable) | Windows PDH `\Energy Meter(*)\Power` · Linux `powercap` RAPL |
| `DDR4 / DDR5 RAM` | Used / total physical memory (`GB` & `%`) | Windows `GlobalMemoryStatusEx` + SMBIOS Type 17 · Linux `/proc/meminfo` · macOS `sysinfo` |
| `iGPU` | Integrated GPU utilization (shown when present) | Windows PDH · Linux DRM sysfs/`fdinfo` |
| `GPU N · GPU` | Overall GPU load (`%`) | AMD ADLX · NVIDIA NVML · WDDM PDH · Linux DRM/`nvidia-smi` |
| `GPU N · 3D / Compute` | Stacked `3D` + `Cmp` sparklines | Windows PDH · Linux DRM `fdinfo` (NVML CUDA for TCC) |
| `GPU N · Copy` | Stacked `Cp0` + `Cp1` copy-engine sparklines | Windows PDH · Linux DRM `fdinfo` |
| `GPU N · Video Codec` | Video decode/encode utilization | Windows PDH / NVML TCC · Linux DRM `fdinfo` |
| `GPU N · VRAM` | Dedicated used / total VRAM (`GB`) | ADLX · NVML · PDH Adapter Memory · AMDGPU sysfs |
| `GPU N · Power` | Board / chip power draw (`W`, 25 W steps) | AMD ADLX · NVIDIA NVML · Linux `hwmon` |
| `Drive X` | Per-physical-drive Read (`R`) & Write (`W`) throughput | Windows PDH `PhysicalDisk` · Linux `/proc/diskstats` |

#### Editing the Tricorder Layout (**Edit Layout**)

| Action | Control |
|---|---|
| Reorder tile | Drag onto the left or right half of another tile |
| Create new row | Drag onto a `── new row ──` bar, or click **↵** on a tile |
| Append to row | Drag onto the **+** drop zone at the end of a row |
| Hide / restore tile | Click **×** on a tile / click **+ Add Tile** |
| Custom tile color | Right-click any tile in edit mode (HSV, RGB, HEX, swatches, or reset) |
| Row height / reset | **‹ / ›** adjusts preferred row height (`±30 px`, `50–400 px`); **↺ Reset** restores defaults |
| Collapse sections | Click **Global System & Graphics** or **CPU Thread Topology** |

### System Monitor
- **Logarithmic Time Axis (`[ Log | Lin ]`)** — cascading 15-tier power-of-2 `LogTimeSeries` (>24 days @ 1 Hz in ~25 KB per series) compresses older samples toward the left instead of dropping them. Brief spikes are preserved via exact max-pooling and drawn as a translucent `avg..max` band.
- **Processes (`Ctrl+5`)** — persistent `(pid, start_time)` identity, Flat / Tree (ancestor-preserving search) / Grouped views, multi-term search, CPU & RAM heat bars, per-process Threads & Handles and optional split Disk R/W (`Columns ▾`), hung-window `NOT RESPONDING` badges (Windows), right-click context menu (incl. quick `Physical Cores Only (No SMT/HT)`), CSV export, self-monitoring pill, Process Inspector drawer (Copy Details, clickable Parent PID, cross-view jumps to Connections / Traffic Graph / Services, sparklines, open sockets, End Task / End Tree with confirmation, Suspend/Resume, Priority incl. `Realtime`, **CPU Affinity & SMT** modal on Windows & Linux with grouped physical/sibling cores, `Physical Only (No SMT/HT)`, P/E-core & half-core presets, and persistent auto-apply rules in `affinity_rules.json`, Windows 11 EcoQoS Efficiency Mode, Open Folder), and **Run New Task (`Ctrl+Shift+R`)**.
- **Performance (`Ctrl+6`)** — left sparkline strip for CPU (with `Kernel Times` red overlay, cache/socket/thread/handle boxes, and P/E-core grid with `PARKED` core indicators), Memory (stacked `In Use | Modified | Standby | Free` composition bar, committed/cached/pool stats, clickable Top Memory Consumers), per-GPU 4-quadrant engine + Dedicated & Shared VRAM charts, aggregate and per-physical-disk oscilloscopes (Windows PDH & Linux `/proc/diskstats`), network adapters, and power/thermals. Double-click any graph for Summary View (`Esc` to exit).
- **Flight Recorder (`Ctrl+7`)** — rolling background ring buffer with **every GPU** tracked individually and switchable between **Combined** (color-coded multi-GPU overlay with per-GPU visibility toggles and peak summary cards) and **Separate** (synchronized per-GPU Utilization % + VRAM % timeline strips with dashed spike threshold lines), automatic **per-GPU spike checks** (load threshold, sudden load bursts, and ≥ 92% VRAM spikes) alongside CPU/RAM/Network/Connection/Disk spike detection, per-GPU spike filter & navigation, manual bookmark markers (`Drop Marker`), logarithmic timeline scrubber, pause/rewind/step (`←`/`→`/`Space`)/jump-to-spike replay, historical process & destination snapshots, `.rtflight.json` export & import, and an **optional opt-in Local Documents Archive** (`<Documents>/RustyTrace/FlightRecorderArchive` on Windows/Linux/macOS) with automatic session rotation, a cross-session `spike_events.jsonl` debugging log, retention/size pruning, and non-destructive offline session replay while live capture keeps running in the background.
- **App History** — sortable persistent per-app CPU time, peak RAM, Disk R/W, Network Tx/Rx, connections seen, and unique remote IPs, with CSV export.
- **Services (`Ctrl+8`) & Startup Apps** — sortable async OS service listing (`Start` / `Stop` / `Restart`, clickable PID → Process, right-click menu, CSV export), **Delayed Autostart Sequence** (`startup_queue.json`) for launching apps in custom order (`▲`/`▼`) with per-app time delays (`After Previous` chaining or `From Start` offsets), initial grace wait, visual timeline preview, live countdown with `Skip Wait` / `Stop`, optional per-app CPU affinity / No-SMT on spawn, and 1-click adoption from OS startup entries (`Delay +`), plus non-destructive OS startup toggles (`StartupApproved` on Windows, XDG `.desktop` on Linux, `LaunchAgents` on macOS) with CSV export.
- **Storage & SMART (`Ctrl+9`)** — mounted volumes, SMART/NVMe health counters, and cancellable async disk-space treemap.
- **Users & Installed Apps** — active OS sessions and sortable installed software/package inventory with CSV export.
- **Info & Benchmarks** — hardware/BIOS/cache specs (`Copy Specs`) and built-in CPU (1T/MT), 256 MB/buffer (512 MB working set) Memory bandwidth, and direct unbuffered Disk sequential R/W benchmarks.
- **5 Themes (WCAG AA)** — `Obsidian Dark`, `Phosphor Green (CRT)`, `Amber CRT`, `Blueprint Blue`, and `Daylight Light`.
- **10 Graph Styles** — `Oscilloscope`, `Tricorder Classic`, `Smooth`, `Stepped`, `Line Only`, `Neon Glow`, `Bars`, `LED Meter`, `Heatmap`, and `Impulse / Dots`, stored per view (with **Apply to All** and **Reset Defaults** in Settings).
- **Update Speed, Always on Top & Mini-Mode** — quick selector for `High (250 ms)`, `Normal (1000 ms)`, `Low (2500 ms)`, or `Pause / Freeze UI`, **Pin** (always on top), and compact floating Mini-Mode (`Ctrl+M`).
- **Debug Console (`F12`) & Crash Logs** — in-app live log viewer with rotating log files and panic crash reports.

---

## Shoutouts & Credits

Only external third-party projects and feature ideas are listed here (exact attribution per feature):

### **Dave Plummer** — [Task Manager OG (TMOG)](https://tmog.org/) ([`@davepl`](https://github.com/davepl))

| Area | Features inspired by TMOG |
|---|---|
| **Time Axis** | Logarithmic peak-preserving time axis (`[ Log \| Lin ]` cascading 15-tier `LogTimeSeries` with `avg..max` spike preservation) |
| **Performance** | `Kernel Times` red CPU overlay, parked CPU core indicator (`PARKED`), P-Core / E-Core topology grid, stacked Memory composition bar (`In Use \| Modified \| Standby \| Free`), 2×2 4-quadrant GPU engine + Dedicated/Shared VRAM charts, per-physical-disk oscilloscopes & `\PhysicalDisk` / `/proc/diskstats` counters, L1/L2/L3 cache & pool boxes, and double-click **Summary View** |
| **Processes** | Persistent `(pid, start_time)` identity across PID reuse, Flat / ancestor-preserving Tree / Grouped views, hung-window `NOT RESPONDING` detection, per-process Threads/Handles & split Disk R/W columns, CPU Affinity modal with P/E-core presets, End Process Tree, `Realtime` priority, Windows EcoQoS Efficiency Mode, Process Inspector & self-monitoring footprint badge |
| **Flight Recorder** | Rolling background telemetry ring buffer with automatic CPU / RAM / Net / Conn / Disk / GPU spike markers, manual bookmark markers, frame-locked pause / rewind / step replay, and `.rtflight.json` export & import |
| **Utilities & Controls** | Cumulative App History, async Services, non-destructive `StartupApproved` toggles, Disk-Space Treemap, unbuffered Disk & Memory bandwidth benchmarks, Update Speed / Freeze UI selector, Always on Top (`Pin`), and floating Mini-Mode |

*RustyTrace is an independent Rust implementation and is not affiliated with or endorsed by Dave Plummer or TMOG.*

### **freak288** ([`nextscript`](https://github.com/nextscript))

| Source | Features inspired by / adapted from |
|---|---|
| **[NetWatch-Map](https://github.com/nextscript/NetWatch-Map)** | OS DNS cache parsing (`ipconfig /displaydns` with Windows OEM codepage decoding, Linux `resolvectl show-cache`), CNAME alias chain propagation, TTL & record-type extraction, streaming/video DNS priority ranking, DoH / DoT / Direct-IP tagging, offline IP-range provider inference, `LISTEN`-socket inbound/outbound direction classification, port-to-service resolution, duplicate connection collapsing (`×N`), NIC adapter filter, reverse-animated inbound graph pulses, Connection Detail Inspector drawer, offline DNS observation log, and on-demand async traceroute |
| **`PyGuardDNS`** *(private repo)* | `O(k)` reverse-label `DomainSuffixTrie` (separate exact `=`, suffix, strict subdomain wildcard `*.`, allow & rewrite tries), conservative literal-bucket `RegexIndex` (`/regex/flags` with zero false negatives & fallback ratio warning), offline blocklist parser (`hosts`, Adblock `||domain^` / `@@||allow^`, plain domains, IP/CIDR), rule conflict & shadowing detection, per-rule session hit counters, priority reordering (`▲`/`▼`), What-If rule simulator, TOML/JSON backup export/import, and offline rule presets |
| **Feature Suggestions** | Non-blocking in-app Git update check button; ordered **Delayed Autostart Sequence** (custom launch order, per-app & login delays, OS startup adoption, `--delay` / `--run-startup-queue`); per-process **CPU Affinity & SMT** `Physical Cores Only (No SMT / HT)` real-core mode, sibling thread pairing & persistent auto-apply affinity rules |

---

## Configuration & Files

Stored in the platform config directory (`%APPDATA%\rustytrace\` on Windows, `~/.config/rustytrace/` on Linux, `~/Library/Application Support/rustytrace/` on macOS):

- `config.toml` — general settings (theme, refresh interval, FPS, zoom scale, graph styles, Flight Recorder window, GPU spike threshold, GPU display mode, opt-in Documents archive retention/size limits, DNS/firewall options).
- `rules.toml` — saved permanent & temporary firewall rules (atomic writes).
- `startup_queue.json` — ordered delayed autostart application sequence, timing mode, delays, and per-app launch affinity presets (atomic writes).
- `affinity_rules.json` — persistent per-process CPU core affinity & No-SMT auto-apply rules (atomic writes).
- `tricorder_layout.json` — Tricorder layout, hidden tiles, custom `#rrggbb` colors, row height, theme mode, tray/autostart preferences, and saved window placement. On first launch, seeds layout/colors read-only from `~/.tricorder_layout.json` if present. Temporarily disconnected GPUs or drives remain dormant until a reset.
- `benchmarks.json` — saved hardware benchmark results.
- `logs/rustytrace.log` — rotating diagnostic log (`2 MiB × 3` backups).
- `logs/crash-*.log` — panic crash reports with stack backtraces.
- `<Documents>/RustyTrace/FlightRecorderArchive/` *(optional, opt-in)* — local Flight Recorder session archive (`sessions/*.rtflight.json`, cross-session `spike_events.jsonl` debugging log, and `index.json` cache) on Windows, Linux, and macOS.

---

## Architecture

```text
assets/
├── rustytrace.ico           # Multi-resolution app icon (16..128 DIB + 256 PNG)
└── rustytrace.png           # 256×256 PNG logo
docs/
└── screenshots/             # Live UI screenshots embedded in README.md
src/
├── main.rs                  # CLI dispatcher, startup flags & eframe entry point
├── bin/launcher.rs          # Windows no-console UAC GUI launcher (RustyTrace.exe)
├── lib.rs                   # Library root exports
├── app_icon.rs              # Shared zero-dependency ICO/texture/Win32 icon loader
├── config.rs                # AppConfig (TOML load/save)
├── diagnostics.rs           # Rotating file logs, ring buffer & panic crash reports
├── dns_cache.rs             # OS DNS cache parser, priority ranking & provider inference
├── suffix_trie.rs           # O(k) DomainSuffixTrie, literal-bucket RegexIndex & blocklist parser
├── trace_file.rs            # .rtrace capture save/load
├── traceroute.rs            # On-demand async native traceroute (tracert / traceroute)
├── core/                    # RuleEngine, RuleStore, FirewallManager, FlowProcessor, EventBus, AppHistory
├── platform/                # OS backends: windows/ (WFP, ETW, EStats, DXGI, SCM), linux/ (nftables), macos/ (pf)
├── telemetry/               # TelemetryHub, LogTimeSeries, FlightRecorder, DiskAnalyzer, BenchmarkRunner
├── tricorder/               # Integrated System Tricorder engine (config, layout, power, pollers, tray, autostart, updater)
└── ui/                      # 14 egui views, charts, themes, Mini-Mode & tricorder_view.rs
```

---

## Download (Prebuilt Releases)

Prebuilt native binaries with SHA-256 checksums are published automatically on [GitHub Releases](https://github.com/DaWasteh/RustyTrace/releases/latest):

| Platform | Archive | Launch |
|---|---|---|
| **Windows 10/11 (x64)** | `RustyTrace-Windows-x64.zip` | Extract and double-click `RustyTrace.exe` (click **Elevate (Admin)** or pass `--elevate` for WFP firewall) |
| **Linux (x64)** | `RustyTrace-Linux-x64.tar.gz` | Extract, then `./rustytrace` (or `sudo -E ./rustytrace` for `nftables` + cgroup v2) |
| **macOS Apple Silicon (arm64)** | `RustyTrace-macOS-arm64.tar.gz` | Extract, then `./rustytrace` (`sudo ./rustytrace` for `pfctl`) |
| **macOS Intel (x64)** | `RustyTrace-macOS-x64.tar.gz` | Extract, then `./rustytrace` (`sudo ./rustytrace` for `pfctl`) |
| **Checksums** | `SHA256SUMS.txt` | Verify with `sha256sum -c SHA256SUMS.txt` or `Get-FileHash` |

> **macOS Gatekeeper note:** Community release binaries are not notarized with an Apple Developer ID. On first launch you may need to allow the binary via **right-click → Open** (or **System Settings → Privacy & Security**).

---

## Build & Run

Requires **Rust (stable)** via [rustup.rs](https://rustup.rs/) (2021 edition; `Cargo.lock` v4 uses Rust 1.85+).

```bash
git clone https://github.com/DaWasteh/RustyTrace.git
cd RustyTrace
```

### Windows
```powershell
cargo build --release

# Copy the lightweight no-console UAC launcher to repo root (or run setup.bat):
copy target\release\rustytrace-launcher.exe RustyTrace.exe

# Launch via GUI launcher (requests UAC automatically; no terminal window):
.\RustyTrace.exe
.\RustyTrace.exe --no-elevate

# Or run the main executable directly:
.\target\release\rustytrace.exe
.\target\release\rustytrace.exe --view tricorder
.\target\release\rustytrace.exe --elevate
```

- `setup.bat` builds the release binaries, updates `RustyTrace.exe`, registers the `.rtrace` file association (with icon), creates a Start Menu shortcut, and optionally registers elevated login autostart via Windows Task Scheduler (`\RustyTrace`).
- `start.bat` launches `target\release\rustytrace.exe` (or `target\debug\rustytrace.exe`) detached with UAC elevation if needed.

### Linux (Ubuntu / Debian)
```bash
sudo apt install build-essential pkg-config libxcb-render0-dev libxcb-shape0-dev \
    libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev libgl1-mesa-dev \
    nftables iproute2

cargo build --release
./target/release/rustytrace

# Elevated for nftables + cgroup v2 per-app blocking:
sudo -E ./target/release/rustytrace
```

### macOS
```bash
cargo build --release
./target/release/rustytrace
```

---

## CLI Flags

```text
rustytrace                    Run GUI application
rustytrace --view <name>      Open a specific view (dashboard, graph, connections, rules,
                              tricorder, processes, performance, flight, history,
                              services, startup, storage, users, hardware)
rustytrace --theme <name>     Override theme (obsidian, phosphor, amber, blueprint, light)
rustytrace --start-normal     Restore last saved window position and size
rustytrace --start-maximized  Start maximized (--maximized)
rustytrace --start-minimized  Start in system tray if enabled, else minimized (--minimized)
rustytrace --start-tray       Start hidden directly in the system tray
rustytrace --delay <secs>     Wait N seconds (0..=600) before opening the GUI
rustytrace --run-startup-queue Execute enabled entries in the delayed autostart sequence
rustytrace --elevate          Relaunch with Administrator / root privileges
rustytrace --debug            Enable debug logging and open a live debug console window
rustytrace --console          Attach or open a live console window for logs
rustytrace --log-level <lvl>  Set log level (error, warn, info, debug, trace)
rustytrace --renderer <name>  Prefer renderer: wgpu (Vulkan) or glow (OpenGL)
rustytrace --snapshot         Print live telemetry JSON summary & exit
rustytrace --verify-firewall  Live elevated end-to-end firewall blocking self-test
rustytrace --cleanup-firewall Remove all RustyTrace kernel firewall filters
rustytrace --install-assoc           Register .rtrace file association (Windows)
rustytrace --uninstall-assoc         Unregister .rtrace file association (Windows)
rustytrace --install-autostart       Enable standard per-user login autostart
rustytrace --install-autostart-admin Enable elevated login autostart via Task Scheduler (Windows)
rustytrace --uninstall-autostart     Remove login autostart (standard + Windows Task Scheduler)
rustytrace file.rtrace               Open a saved .rtrace trace file
rustytrace --help             Show usage
```

The root launcher `RustyTrace.exe` additionally supports `--no-elevate` to skip the UAC prompt.

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+1..9` | Switch views (`Dashboard`, `Traffic Graph`, `Connections`, `Rules`, `Processes`, `Performance`, `Flight Recorder`, `Services`, `Storage & SMART`) |
| `Ctrl+T` | Open System Tricorder |
| `Ctrl+F` | Focus the active view's search filter (`Connections`, `Rules`, `Processes`, `App History`, `Services`, `Startup`, `Installed Apps`) |
| `Ctrl+N` | Open new firewall rule dialog |
| `Ctrl+Shift+R` | Open Run New Task dialog |
| `Ctrl+M` | Toggle floating Mini-Mode |
| `Delete` | Prompt End Task confirmation for the selected process (`Processes` view) |
| `←` / `→` / `Space` | Step backward/forward (`Shift` = ±10 frames) and pause/resume in `Flight Recorder` |
| `F12` | Toggle in-app Debug & Diagnostics console |
| `Esc` | Close active dialog/modal, or exit Summary View / Tricorder Focus Mode |
| `Ctrl++` / `Ctrl+-` / `Ctrl+0` | Increase / decrease / reset UI zoom scale |

---

## Testing

```powershell
# Unit & integration tests:
cargo test --all-targets

# Live hardware & network JSON snapshot:
.\target\release\rustytrace.exe --snapshot

# Elevated loopback firewall self-test (permanent + temporary TTL + cleanup):
.\target\release\rustytrace.exe --verify-firewall
```

---

## Versioning

RustyTrace uses base-10 rollover versioning per commit/release step:

- `1.0.0 → 1.0.1 → … → 1.0.9 → 1.1.0`
- `1.9.9 → 2.0.0`

---

## Documentation & Community

- [Changelog](CHANGELOG.md) — version history and release highlights
- [Contributing](CONTRIBUTING.md) — build instructions, style checks, and PR guidelines
- [Security Policy](SECURITY.md) — private vulnerability reporting and kernel firewall notes

---

## License

Copyright © 2026 [DaWasteh](https://github.com/DaWasteh). Licensed under the [MIT License](LICENSE).
