# RustyTrace OG

Pure Rust cross-platform **Network Monitoring & Per-App/Per-IP Firewall Control** unified with a **TMOG (Task Manager OG)-inspired System Monitor** — native GPU-accelerated `egui` UI with zero Electron bloat.

| Platform | Priority | Firewall Engine | Network Telemetry | System Telemetry |
|----------|----------|-----------------|-------------------|------------------|
| **Windows 10/11** | **Prio 0** | Native User-Mode **WFP** (`fwpuclnt.dll`, per-app `ALE_APP_ID` + IPv4/IPv6/CIDR/port/proto, persistent & dynamic temp sessions) + `SetTcpEntry` socket kill | **ETW** `Microsoft-Windows-Kernel-Network` (TCP + UDP bytes) + **TCP EStats** (bytes & RTT) + IP Helper | DXGI + PDH Multi-GPU (VRAM & engines), P/E-Core topology, SCM Services, Registry `StartupApproved`, WTS Users, Installed Apps, SMART |
| **Ubuntu / Linux** | **Prio 1** | **nftables** (`inet rustytrace`) + **cgroup v2** per-app scoping + `ss -K` socket kill | `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` + `ss -tinH` (`tcp_info` bytes & RTT) | `systemd` services, XDG autostart, `dpkg-query`, DRM/sysfs & `nvidia-smi` GPU, `cpu_capacity` P/E cores, `smartctl`/sysfs SMART |
| **macOS** | **Prio 4** | **pfctl** anchor (`com.rustytrace`, host-wide IP/port scope) | `lsof -i -n -P` | `launchctl`, `LaunchAgents`, `/Applications`, `system_profiler` GPU, `sysctl` P/E cores |

## Special Thanks & Credits

Big shoutout to **[freak288](https://github.com/freak288)** (`nextscript`):
- **DNS Cache Parsing & Priority Ranking** inspired by [NetWatch-Map](https://github.com/nextscript/NetWatch-Map)
- **DomainSuffixTrie + RegexIndex** O(k) domain matching inspired by [PyGuardDNS](https://github.com/nextscript/PyGuardDNS)

System monitor design inspired by Dave Plummer's [Task Manager OG (tmog.org)](https://tmog.org/).

## Key Features

### Network & Control
- **Summary Dashboard**: unified CPU, RAM, Multi-GPU, Network Tx/Rx, Active Connections, Block Rules KPIs, dual live oscilloscopes, Top Talkers, Top Destinations with 1-click Perm/Temp Block, and live firewall event feed.
- **Interactive Traffic Graph**: draggable/zoomable App ↔ Destination (IP/Domain or Provider/ASN) map in **Columns** or **Radial** layout, smooth animated packet flow pulses, dashed red blocked edges, click inspector with 1-click block, plus Multi-App Bandwidth Timeline & Protocol/Provider charts.
- **Connections & Web/DNS**: live deduplicated TCP/UDP (IPv4 & IPv6) table with Flat / By App / By IP grouping, real bytes & RTT (when elevated), inline `Block` (permanent), `Temp ▾` (`1m`/`5m`/`15m`/`30m`/`1h`/`4h`/`24h`), `Kill` socket, CSV export, `.rtrace` save/load, DNS Cache browser, and interactive `DomainSuffixTrie` / `RegexIndex` matcher.
- **Firewall Rules**: per-app + per-IP/CIDR, per-app + domain (auto-synced resolved IPs), entire app, or global IP/domain rules; port & port-range; TCP/UDP/ICMP/ANY; Outbound/Inbound/Both; **permanent** (persistent WFP filter surviving reboot!) vs **temporary** (dynamic WFP session + ticking live TTL countdown bar, `+15m`, `Make Perm`, automatic expiry reaper). Honest enforcement badges (`WFP PERM`, `WFP TEMP`, `NFT APP`, `HOST IP`, `NEEDS ADMIN`, `WAIT APP`).

### System Monitor (TMOG)
- **Processes**: persistent process identity `(pid, start_time)` across PID reuse, Flat / Tree / Grouped views, CPU & RAM heat bars, live per-process network rates, self-monitoring pill, Process Inspector drawer (cmdline, sparklines, open sockets with per-IP block, End Task, Suspend/Resume, Priority, Open Folder).
- **Performance Oscilloscope**: left sparkline selector strip for CPU (with **P-Core vs E-Core** color-coded per-core grid), Memory, **every GPU separately** (real system-wide dedicated & shared VRAM + 3D/Copy/Video/Compute utilization), Network Adapters, Disk I/O, and Power & Thermals (unresponsive sensors honestly labeled, never fabricated).
- **Flight Recorder**: continuous background ring buffer with automatic CPU/RAM/Network/Connection spike detection, pause/rewind/step/jump-to-spike timeline scrubber, historical process & destination snapshots, and `.rtflight.json` export.
- **App History**: cumulative persistent per-application CPU time, peak RAM, Disk R/W, Network Sent/Recv, and unique remote IPs contacted.
- **Services**, **Startup Apps** (official non-destructive `StartupApproved` on Windows / XDG `.desktop` on Ubuntu), **Storage & SMART + Interactive Disk-Space Treemap Analyzer**, **Users & Installed Apps**, and **Hardware Info & Built-in Benchmarks** (CPU 1T/MT, Memory bandwidth, Disk sequential R/W).
- **5 Precision Themes**: `Obsidian Dark`, `Phosphor Green (CRT)`, `Amber CRT (OG)`, `Blueprint Blue`, `Daylight Light`.
- **Floating Mini-Mode** (`Ctrl+M`): Winamp-style compact always-on-top live telemetry widget.

## Build & Run

### Windows
```powershell
cargo build --release
.\target\release\rustytrace.exe
# Or launch elevated directly (Admin UAC for WFP blocking, ETW & TCP EStats):
.\target\release\rustytrace.exe --elevate
```

### Ubuntu / Linux
```bash
sudo apt install build-essential pkg-config libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev libgl1-mesa-dev nftables iproute2
cargo build --release
./target/release/rustytrace
# Or elevated for nftables + cgroup v2 blocking:
sudo -E ./target/release/rustytrace
```

### CLI Commands
```text
rustytrace                    Run GUI application
rustytrace --elevate          Relaunch with Administrator / root privileges
rustytrace --snapshot         Print live telemetry JSON summary & exit
rustytrace --verify-firewall  Live elevated end-to-end firewall blocking self-test
rustytrace --cleanup-firewall Remove all RustyTrace kernel firewall filters
rustytrace --install-assoc    Register .rtrace file association (Windows)
rustytrace --uninstall-assoc  Unregister .rtrace file association (Windows)
rustytrace file.rtrace        Open a saved .rtrace trace file
```

### Keyboard Shortcuts
- `Ctrl+1..9`: switch views (`Dashboard`, `Traffic Graph`, `Connections`, `Rules`, `Processes`, `Performance`, `Flight Recorder`, `Services`, `Storage & SMART`)
- `Ctrl+N`: new firewall rule dialog
- `Ctrl+M`: toggle floating Mini-Mode
- `Ctrl++` / `Ctrl+-` / `Ctrl+0`: adjust/reset UI zoom
