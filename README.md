# RustyTrace OG

> Pure Rust cross-platform **Network Monitor & Per-App/Per-IP Kernel Firewall**, unified with a **TMOG-inspired Task Manager** and the full **System Tricorder v2.7.9** 30 FPS hardware dashboard — native GPU-accelerated `egui` UI with zero Electron or Python runtime overhead.

![Version](https://img.shields.io/badge/version-1.0.1-4da3ff?style=flat-square)
![Rust](https://img.shields.io/badge/rust-pure%20Rust%20(2021)-orange?style=flat-square)
![Tricorder](https://img.shields.io/badge/tricorder-v2.7.9%20integrated-00ff88?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

---

## ✨ Overview

RustyTrace OG combines three native system tools in a single fast executable (`eframe` / `egui` over OpenGL/glow):

1. **Network Control & Kernel Firewall** — live TCP/UDP (IPv4 & IPv6) socket tracking, interactive App ↔ Destination traffic graph, DNS cache inspection, O(k) domain suffix/regex matching, and real kernel-enforced permanent & temporary (TTL) per-app/per-IP blocking.
2. **System Tricorder (`Ctrl+T`)** — complete native Rust port of [System Tricorder v2.7.9](https://github.com/DaWasteh/System-Tricorder): 30 FPS hardware tiles on dedicated non-blocking sensor threads, AMD ADLX & NVIDIA NVML FFI, CPU/GPU power draw, SMBIOS DDR4/DDR5 detection, per-drive I/O, free-form drag-and-drop row layout, per-tile custom RGB/HEX colours, system tray, and cross-platform autostart.
3. **System Monitor (TMOG-Inspired)** — precision task manager across 14 views with persistent process identity `(pid, start_time)`, P/E-core topology, performance oscilloscopes, Flight Recorder time-travel with automatic spike markers, cumulative App History, Services, Startup Apps, Storage/SMART + interactive Disk Treemap, Users & Installed Apps, and built-in hardware benchmarks.

### Platform Support

| Platform | Firewall Engine | Network Telemetry | System & Tricorder Telemetry |
|----------|-----------------|-------------------|------------------------------|
| **Windows 10/11** | Native user-mode **WFP** (`fwpuclnt.dll`, per-app `ALE_APP_ID` + IPv4/IPv6/CIDR/port/proto, persistent & dynamic temp TTL sessions) + `SetTcpEntry` socket kill | **ETW** `Microsoft-Windows-Kernel-Network` (TCP + UDP bytes) + **TCP EStats** (bytes & RTT) + IP Helper | DXGI + PDH Multi-GPU (VRAM & 3D/Compute/Copy0/Copy1/Codec), native **AMD ADLX** (`amdadlx64.dll`) & **NVIDIA NVML** (`nvml.dll`, WDDM + TCC) FFI, PDH Energy Meter (RAPL) CPU power, SMBIOS Type 17 DDR4/DDR5, PDH `PhysicalDisk` I/O, `GetLogicalProcessorInformationEx` P/E & HT/SMT topology, SCM Services, Registry `StartupApproved`, WTS Users, Installed Apps, SMART, native `Shell_NotifyIconW` System Tray & DWM titlebar theming |
| **Linux (Ubuntu & others)** | **nftables** (`inet rustytrace`) + **cgroup v2** per-app scoping + `ss -K` socket kill | `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` + `ss -tinH` (`tcp_info` bytes & RTT) | `/proc/stat`, `/proc/meminfo`, DRM sysfs (`gpu_busy_percent`, VRAM), `/proc/*/fdinfo/*` GPU engines, `nvidia-smi`, `hwmon` GPU power, `powercap` RAPL CPU power (with wrap-around handling), `/proc/diskstats` whole-disk I/O, `cpu_capacity` P/E cores, `systemd` services, XDG autostart, `dpkg-query`, `smartctl`/sysfs SMART |
| **macOS** | **pfctl** anchor (`com.rustytrace`, host-wide IP/port scope) | `lsof -i -n -P` | `sysinfo` CPU/RAM, `sysctl` P/E cores, `system_profiler` GPU, `launchctl`, `LaunchAgents`, `/Applications` |

---

## 🙏 Special Thanks & Credits

RustyTrace OG stands on the shoulders of awesome creators and open-source projects — huge respect and thanks to:

### 🖥️ Big Shoutout to **Dave Plummer** — [Task Manager OG (tmog.org)](https://tmog.org/)

Massive thanks and credit to **Dave Plummer** ([tmog.org](https://tmog.org/) · [GitHub `@davepl`](https://github.com/davepl)), the original creator of the classic Windows NT Task Manager and *Dave's Garage*. The entire **Task Manager / System Monitor** side of RustyTrace OG is directly inspired by his **Task Manager OG (TMOG)** design philosophy — zero Electron bloat, honest telemetry (never fabricating missing sensors), and precision instrumentation built for modern hardware:

| Feature Area | Inspired by TMOG |
|---|---|
| **Processes** | Persistent `(pid, start_time)` identity across PID reuse, Flat/Tree (ancestor-preserving search)/Grouped views, CPU Affinity modal (P/E-core grid), End Process Tree, EcoQoS Efficiency Mode, `Realtime` priority, Inspector drawer & self-monitoring footprint badge |
| **Performance Oscilloscopes** | **Logarithmic peak-preserving time axis** (compresses older history toward the left so brief spikes remain visible over hours/days, toggleable `[ Log \| Lin ]`), **Kernel Times** red overlay, classic left sparkline strip, **P-Core vs E-Core** core grid (`C / T` + GHz), **2×2 4-quadrant GPU engine + VRAM** charts, hardware `\PhysicalDisk` counters, commit/cache/pools & L1/L2/L3 specs |
| **Flight Recorder** | Continuous background ring buffer with automatic CPU/RAM/Network/Connection spike markers, logarithmic timeline scrubber, immutable frame-locked pause/rewind/step & JSON export |
| **App History & Management** | Cumulative multi-session per-app resource totals, async Services (with OS descriptions), non-destructive Startup Apps, Users & Installed Apps, **Run New Task (`Ctrl+Shift+R`)** |
| **Storage, Benchmarks & UI** | SMART health + interactive Disk-Space Treemap (with accurate `Other` remainder & cancellable scans), direct unbuffered Disk & 512 MB RAM benchmarks, **5 WCAG-AA precision/CRT themes**, **Summary View** (double-click graph), **Update Speed / Freeze UI**, **Always on Top (`Pin`)** & Winamp-style floating Mini-Mode |

*Note: RustyTrace OG is an independent, clean-room pure Rust implementation inspired by TMOG's concepts and is not affiliated with or endorsed by Dave Plummer or TMOG.*

### 🌐 Big Shoutout to **[freak288](https://github.com/freak288)** (`nextscript`)

Huge shoutout to **[freak288](https://github.com/freak288)** ([nextscript](https://github.com/nextscript)) — core network, DNS, and filtering features come directly from his projects and ideas:

| Feature | Inspired by | Repository |
|---|---|---|
| **DNS Cache Parsing & Priority Ranking** (`ipconfig /displaydns`, streaming/video priority, DoH/DoT browser awareness & IP-range provider inference) | **NetWatch-Map** | [github.com/nextscript/NetWatch-Map](https://github.com/nextscript/NetWatch-Map) |
| **DomainSuffixTrie + RegexIndex** (`O(k)` suffix/wildcard matching & literal-bucket pre-filtering for firewall rules) | **PyGuardDNS** | [github.com/nextscript/PyGuardDNS](https://github.com/nextscript/PyGuardDNS) |
| **In-App Update Button** | Feature idea in System Tricorder | [github.com/DaWasteh/System-Tricorder](https://github.com/DaWasteh/System-Tricorder) |

### 📊 **[System Tricorder](https://github.com/DaWasteh/System-Tricorder)** (`v2.7.9`)

The integrated **System Tricorder** tab is a complete pure-Rust port of [System Tricorder v2.7.9](https://github.com/DaWasteh/System-Tricorder), retaining schema compatibility with `~/.tricorder_layout.json` and implementing its core config-sanitization, layout-migration, dormant-tile-preservation, and CPU power-aggregation invariants (originally formally verified in Lean 4).

---

## 🚀 Key Features

### 1. Network Monitoring & Kernel Firewall Control
- **Summary Dashboard (`Ctrl+1`)** — unified CPU, RAM, Multi-GPU, Network Tx/Rx, Active Connections, and Block Rules KPIs, dual live oscilloscopes, Top Talkers, Top Destinations with 1-click Permanent/Temporary Block, and live firewall event feed.
- **Interactive Traffic Graph (`Ctrl+2`)** — draggable & zoomable App ↔ Destination (IP/Domain or Provider/ASN) map in **Columns** or **Radial** layout, smooth animated packet-flow pulses (up to 60 Hz), dashed red blocked edges, click inspector with 1-click block, plus Multi-App Bandwidth Timeline and Protocol/Provider charts.
- **Connections & Web/DNS (`Ctrl+3`)** — live deduplicated TCP/UDP (IPv4 & IPv6) table with Flat / By App / By IP grouping, real kernel bytes & RTT (when elevated), inline `Block` (permanent), `Temp ▾` (`1m`/`5m`/`15m`/`30m`/`1h`/`4h`/`24h`), `Kill` socket, CSV export, `.rtrace` save/load, DNS Cache browser, and interactive `DomainSuffixTrie` / `RegexIndex` tester.
- **Firewall Rules (`Ctrl+4`)** — per-app + per-IP/CIDR, per-app + domain (auto-synced resolved IPs), entire app, or global IP/domain rules; port & port-range; TCP/UDP/ICMP/ANY; Outbound/Inbound/Both; **permanent** (persistent WFP filter surviving reboot) vs **temporary** (dynamic WFP session with ticking live TTL countdown bar, `+15m`, `Make Perm`, automatic expiry reaper). Honest enforcement badges (`WFP PERM`, `WFP TEMP`, `NFT APP`, `HOST IP`, `NEEDS ADMIN`, `WAIT APP`).

### 2. System Tricorder (`Ctrl+T` — 30 FPS Hardware Dashboard)
- **Dedicated Non-Blocking Sensor Threads** — heavy/driver-backed sensors (ADLX, NVML, Energy Meter, GPU adapter memory, physical disk I/O) run on independent background pollers with stale-data expiry (`2 s` / `5 s`) and a lock-protected latest-value slot so a stalling GPU driver never freezes the UI. Drops automatically to low-overhead polling on other tabs and pauses completely when hidden in the system tray.
- **Scale-to-Fit Layout** — fits all active tile rows and the CPU thread topology simultaneously inside the viewport (compact `640×360` minimum floor, no scrollbars unless rows shrink below readability).
- **Focus Mode (`⛶` / `Esc`)** — hides the RustyTrace sidebar, top bar, and status bar for a pure full-window System Tricorder experience.
- **Darkmode / Lightmode / App-Theme** — live switcher right in the Tricorder header with native Windows DWM dark/light titlebar synchronization, theme-scoped dropdown popups/tooltips/modals (so Dark-in-Light and Light-in-Dark stay crisp), stored custom RGB/HEX tile colours preserved on disk, and automatic WCAG contrast adjustment at render time so e.g. `#ffffff` drive tiles or bright yellow GPU labels remain legible on light cards.
- **Multi-Style Graphs, 5 Simultaneous Time Windows & Hover Crosshair** — live header controls for **10 pure-vector graph styles** (default: `Tricorder Classic`), **5 parallel timestamp-accurate histories** (`3s` @ 30 FPS default, `30s`, `120s`, `5m`, and **`Log (TMOG · Gesamt)`** logarithmic peak-preserving multi-tier axis — off-tab idle polling never stretches axes and decaying peaks never distort hover readouts), interactive **hover crosshair** (`%`, `W`, `GB`, `MB/s`, plus `Peak` & `Avg` on compressed buckets), and a **1-click `TMOG` view toggle** directly to the Performance Oscilloscope.
- **Responsive Live Clock & Date** — switches smoothly between inline (`≥ 1300 px`), stacked (`900–1299 px`), and time-only (`< 900 px`).
- **System Tray, Autostart & In-App Update Check** — click **Optionen** for `minimize_to_tray`, `close_to_tray`, per-user login autostart (`Windows HKCU\...\Run`, Linux XDG `.desktop`, macOS `LaunchAgents`) with configurable start mode (`Normal`, `Maximiert`, `Minimiert`) and optional `--view tricorder`, plus `~/.tricorder_layout.json` import/export. Click **Update** for a non-blocking Git checkout update check (`git fetch` + optional `git pull --ff-only --autostash`).

#### Monitored Tricorder Tiles

| Tile | Metric | Data Source |
|---|---|---|
| `CPU Gesamt` | Total CPU utilisation (`%`) | Windows `NtQuerySystemInformation` · Linux `/proc/stat` · macOS `sysinfo` |
| `CPU · Leistungsaufnahme` | CPU package/socket power (`W`, priority-tiered, never double-counted; `k.A.` if absent) | Windows PDH `\Energy Meter(*)\Power` (locale-neutral, incl. AMD per-core RAPL fallback) · Linux `powercap` RAPL (wrap-around safe) |
| `DDR4 / DDR5 RAM` | Used / total physical memory (`GB` & `%`) | Windows `GlobalMemoryStatusEx` + SMBIOS Type 17 · Linux `/proc/meminfo` · macOS `sysinfo` |
| `iGPU` | Integrated GPU utilisation (only shown when hardware exists) | Windows PDH (DXGI VRAM + PCI Device ID classification) · Linux DRM sysfs/`fdinfo` |
| `GPU N · GPU` | Overall driver-native GPU load (`%`) | Windows AMD ADLX / NVIDIA NVML (WDDM & TCC) / WDDM PDH · Linux AMDGPU sysfs / `nvidia-smi` / DRM |
| `GPU N · 3D / Compute` | Dual stacked `3D` + `Cmp` sparklines | Windows PDH · Linux DRM `fdinfo` (NVML CUDA for TCC) |
| `GPU N · Copy` | Dual stacked `Cp0` + `Cp1` copy-engine sparklines | Windows PDH · Linux DRM `fdinfo` |
| `GPU N · Video Codec` | Video decode/encode utilisation | Windows PDH / NVML TCC · Linux DRM `fdinfo` |
| `GPU N · VRAM` | Dedicated used / total VRAM (`GB`) | ADLX / NVML / PDH Adapter Memory / AMDGPU sysfs |
| `GPU N · Leistungsaufnahme` | Board / chip power draw (`W`, auto-scaling 25 W steps) | AMD ADLX · NVIDIA NVML · Linux `hwmon` |
| `Drive X` | Per-physical-drive Read (`R`) & Write (`W`) `MB/s` (auto-scales to `GB/s`) | Windows PDH `PhysicalDisk` · Linux `/proc/diskstats` |

#### Customising the Tricorder Layout (**Edit Layout**)

| Action | Control |
|---|---|
| Reorder tile | Drag onto the left or right half of another tile |
| Create new row | Drag onto a `── new row ──` bar between rows, or click **↵** on a tile |
| Append to row | Drag onto the **+** drop zone at the end of a row |
| Hide / restore tile | Click **×** on a tile / click **+ Add Tile** |
| Custom tile colour | Right-click any tile in edit mode (HSV spectrum, RGB, HEX `#rrggbb`, swatches, or reset) |
| Row height / factory reset | **‹ / ›** adjusts preferred row height (`±30 px`, `50–400 px`); **↺ Reset** restores defaults |
| Collapse sections | Click **Global System & Graphics** or **CPU Thread Topology** header |

#### CPU Thread Topology Modes
- **Intel Hybrid (P+E cores)** — separate responsive grids using true logical CPU indices (including interleaved Arrow Lake / Meteor Lake topologies), with HT siblings paired vertically under their P-core.
- **HT / SMT** — physical cores and logical siblings paired in aligned columns (auto-styled for AMD Ryzen `SMT` and Intel Core `HT`).
- **Single-thread cores** — uniform responsive grid.

### 3. System Monitor (TMOG-Inspired)
- **Logarithmic Peak-Preserving Time Axis (`[ Log | Lin ]`)** — cascading 15-tier power-of-2 `LogTimeSeries` (>24 days @ 1 Hz in ~25 KB per series) compresses older frames logarithmically toward the left instead of scrolling them off. Brief 1-second spikes are merged via exact `max` (never averaged away!), rendered with a translucent `avg..max` peak-envelope ribbon and non-overlapping logarithmic grid ticks (`-1h` … `-10s` · `jetzt`). Default is `Log` across all TMOG views, with instant `[ Log | Lin ]` toggling everywhere.
- **Processes (`Ctrl+5`)** — persistent identity `(pid, start_time)`, Flat / Tree (full ancestor chain preserved while filtering) / Grouped views, CPU & RAM heat bars, live per-process network rates, self-monitoring pill, Process Inspector drawer (cmdline with **Copy**, sparklines, open sockets with per-IP block, End Task, **End Tree** with confirmation, Suspend/Resume with `Suspended` badge, Priority incl. **`Realtime`**, **CPU Affinity…** modal with P/E-core colour grid & `All`/`P-Cores`/`E-Cores` presets, Windows 11 **EcoQoS Efficiency Mode**, Open Folder) and **Run Task… (`Ctrl+Shift+R`)**.
- **Performance Oscilloscope (`Ctrl+6`)** — left sparkline selector strip for **CPU** (`Kernel Times` red overlay toggle, Sockets/Threads/Handles/L1/L2/L3 cache boxes, hybrid P-Core vs E-Core grid with `C / T` and live GHz), **Memory** (Committed bar, Cached, Paged & Non-Paged Pools), **every GPU separately** (**2×2 4-quadrant 3D / Copy / Video Codec / Compute engine charts** + dedicated VRAM chart), **Network Adapters**, **Disk I/O** (native Windows PDH `\PhysicalDisk` Active % / IOPS / Queue counters with hardware badge), and **Power & Thermals** (interactive hover crosshairs + double-click any graph for **TMOG Summary View**).
- **Flight Recorder (`Ctrl+7`)** — continuous background ring buffer with automatic CPU/RAM/Network/Connection spike detection, logarithmic timeline scrubber, immutable frame-locked pause/rewind/step/jump-to-spike replay, historical process & destination snapshots, and `.rtflight.json` export.
- **App History** — cumulative persistent per-application CPU time, peak RAM, Disk R/W, Network Sent/Recv, and unique remote IPs contacted.
- **Services (`Ctrl+8`)** — asynchronous background OS service scan (`Start` / `Stop` / `Restart` via Windows SCM with indirect Registry descriptions, Linux `systemd`, macOS `launchctl`).
- **Startup Apps** — non-blocking official `StartupApproved` toggle on Windows, XDG `.desktop` on Linux, `LaunchAgents` on macOS.
- **Storage & SMART (`Ctrl+9`)** — mounted volumes, SMART/NVMe health counters, and cancellable asynchronous interactive Disk-Space Treemap Analyzer (with exact `Other` remainder bucket).
- **Users & Installed Apps** — active OS sessions and asynchronous installed software/package inventory.
- **Info & Benchmarks** — motherboard/BIOS/CPU sockets & L1/L2/L3 cache specs and built-in CPU (1T/MT), 256 MB (512 MB working set) Memory bandwidth, and aligned direct unbuffered Disk sequential R/W benchmarks (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH` on Windows).
- **5 WCAG-AA Precision Themes** — `Obsidian Dark`, `Phosphor Green (CRT)`, `Amber CRT (OG)`, `Blueprint Blue`, `Daylight Light` — verified against WCAG 2.1 AA contrast ratios (`≥ 4.5:1`) across surfaces, selected rows, hover tooltips, open dropdown popups, buttons, dual-pass segmented bars, and hint texts.
- **10 Switchable Graph Display Styles (Everywhere)** — every view with charts (System Tricorder, Dashboard, Performance Oscilloscope, Flight Recorder Timeline, Traffic Graph Bandwidth Charts, Processes Inspector, Mini-Mode, and Sidebar CPU sparkline via right-click) supports live switching across **`Oszilloskop (TMOG)`**, **`Tricorder Classic`**, **`Smooth (Kurve)`**, **`Stufen (Digital)`**, **`Linie (Pur)`**, **`Neon Glow`**, **`Balken (Histogramm)`**, **`LED-Meter`**, **`Heatmap`**, and **`Impulse / Dots`**. Each view stores its own preference and keeps its authentic standard default (`Tricorder Classic` for System Tricorder, `Oszilloskop (TMOG)` for all TMOG views); Settings also provides **Apply to All** and **Reset Defaults**.
- **Update Speed / Freeze UI, Summary View & Always on Top** — top-bar quick selector for `High (250 ms)`, `Normal (1000 ms)`, `Low (2500 ms)`, or `Pause / Freeze UI`, **Always on Top (`Pin`)** button, **double-click Summary View**, and **1-click `Tricorder ↔ TMOG`** view switching.
- **Floating Mini-Mode (`Ctrl+M`)** — Winamp-style compact always-on-top live telemetry widget with built-in graph style switcher.
- **Silent Native Windows GUI Launch** — built with `windows_subsystem = "windows"` (`PE_SUBSYSTEM = WINDOWS_GUI`) and `CREATE_NO_WINDOW` on all helper subprocesses so **no terminal window stays open** on GUI startup (`AttachConsole` attaches only for explicit CLI flags like `--help` or `--snapshot`).

---

## 🗂️ Configuration & Files

All files are written cleanly inside the platform config directory (`%APPDATA%\rustytrace\` on Windows, `~/.config/rustytrace/` on Linux, `~/Library/Application Support/rustytrace/` on macOS):

- `config.toml` — general app settings (theme, refresh interval, FPS, zoom scale, Flight Recorder window, DNS/firewall preferences).
- `rules.toml` — saved permanent & temporary firewall rules (atomic writes).
- `tricorder_layout.json` — System Tricorder layout, hidden tiles, custom `#rrggbb` tile colours, `min_row_h`, theme mode, tray/autostart preferences, collapsed states, and saved window placement.
  - On **first launch**, if a standalone `~/.tricorder_layout.json` exists, RustyTrace automatically seeds your tile layout, row height, theme, and custom colours from it (**read-only** — tray/autostart stay opt-in until enabled in **Optionen**).
  - Explicit **Import** and **Export** buttons for `~/.tricorder_layout.json` are available inside **Optionen** (preserving unknown keys such as Qt window geometry).
  - Temporarily disconnected GPUs or drives are kept intact as dormant tiles until a factory **↺ Reset**.

---

## 🏗️ Architecture

```text
src/
├── main.rs                  # CLI dispatcher, startup flags & eframe entry point
├── lib.rs                   # Library root exports
├── config.rs                # AppConfig (TOML load/save)
├── dns_cache.rs             # OS DNS cache parser, priority ranking & provider inference
├── suffix_trie.rs           # O(k) DomainSuffixTrie & literal-bucket RegexIndex
├── trace_file.rs            # .rtrace capture save/load
├── core/                    # RuleEngine, RuleStore, FirewallManager, FlowProcessor, EventBus, AppHistory
├── platform/                # OS abstraction: windows/ (WFP, ETW, EStats, DXGI, SCM), linux/ (nftables), macos/ (pf)
├── telemetry/               # Central TelemetryHub, FlightRecorder, DiskAnalyzer, BenchmarkRunner, RingSeries
├── tricorder/               # Pure-Rust System Tricorder v2.7.9 engine
│   ├── config.rs            # Total config sanitizer, hex validation, Lightmode colour protection, atomic JSON
│   ├── layout.rs            # Free-form row grid, two-pass migration, anchor recovery & dormant preservation
│   ├── power.rs             # 8-tier PDH CPU package power & Linux RAPL wrap-around arithmetic
│   ├── telemetry.rs         # Adaptive 30 FPS coordinator & SensorPoller with stale-data expiry
│   ├── telemetry_win.rs     # Native Windows PDH, AMD ADLX FFI, NVIDIA NVML FFI (WDDM/TCC), SMBIOS, topology
│   ├── telemetry_unix.rs    # Linux DRM sysfs, /proc/*/fdinfo/*, powercap RAPL, hwmon, /proc/diskstats & macOS
│   ├── autostart.rs         # Cross-platform per-user login autostart & --start-* CLI flag parser
│   ├── tray.rs              # Native Windows Shell_NotifyIconW tray icon & DWM dark/light titlebar sync
│   └── updater.rs           # Non-blocking Git checkout update check & --ff-only pull helper
└── ui/                      # 14 egui views, charts, themes, floating Mini-Mode & tricorder_view.rs
```

---

## 🛠️ Build & Run

Requires **Rust 1.82+** (2021 edition).

### Windows
```powershell
cargo build --release
.\target\release\rustytrace.exe

# Launch directly in the System Tricorder tab:
.\target\release\rustytrace.exe --view tricorder

# Launch elevated (Admin UAC for WFP blocking, ETW byte counters & TCP EStats):
.\target\release\rustytrace.exe --elevate
```

### Ubuntu / Linux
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

## 💻 CLI Commands & Startup Flags

```text
rustytrace                    Run GUI application
rustytrace --view <name>      Open a specific view (dashboard, graph, connections, rules,
                              tricorder, processes, performance, flight, history,
                              services, startup, storage, users, hardware)
rustytrace --theme <name>     Override theme (obsidian, phosphor, amber, blueprint, light)
rustytrace --start-normal     Restore last saved window position and size
rustytrace --start-maximized  Start maximized (alias: --maximized)
rustytrace --start-minimized  Start in system tray if tray is enabled, else minimized (--minimized)
rustytrace --start-tray       Start hidden directly in the system tray
rustytrace --elevate          Relaunch with Administrator / root privileges
rustytrace --snapshot         Print live telemetry JSON summary & exit
rustytrace --verify-firewall  Live elevated end-to-end firewall blocking self-test
rustytrace --cleanup-firewall Remove all RustyTrace kernel firewall filters
rustytrace --install-assoc    Register .rtrace file association (Windows)
rustytrace --uninstall-assoc  Unregister .rtrace file association (Windows)
rustytrace file.rtrace        Open a saved .rtrace trace file
rustytrace --help             Show usage
```

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+1..9` | Switch views (`Dashboard`, `Traffic Graph`, `Connections`, `Rules`, `Processes`, `Performance`, `Flight Recorder`, `Services`, `Storage & SMART`) |
| `Ctrl+T` | Open **System Tricorder** tab |
| `Esc` | Exit Tricorder Focus Mode / TMOG Summary View / cancel active tile drag |
| `Ctrl+N` | Open new firewall rule dialog |
| `Ctrl+Shift+R` | Open Run New Task dialog (with optional Run as Administrator) |
| `Ctrl+M` | Toggle floating Mini-Mode widget |
| `Ctrl++` / `Ctrl+-` / `Ctrl+0` | Increase / decrease / reset UI zoom scale |

---

## 🧪 Testing & Verification

```powershell
# Full unit & integration test suite (including Tricorder config/layout/power invariants & live engine smoke test):
cargo test --all-targets

# Print live hardware & network JSON snapshot:
.\target\release\rustytrace.exe --snapshot

# Elevated end-to-end loopback firewall self-test (permanent + temporary TTL + clean teardown):
.\target\release\rustytrace.exe --verify-firewall
```

---

## 📄 License

MIT — do whatever you want with it.
