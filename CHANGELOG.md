# Changelog

All notable changes to RustyTrace are documented here.
RustyTrace uses base-10 rollover versioning (`1.0.9 → 1.1.0`, `1.9.9 → 2.0.0`).

## [1.1.5] - 2026-12-07

### Added
- **Flight Recorder Multi-GPU Display (Combined & Separate)** — records telemetry for **every detected GPU** (`FlightGpuEntry`: index, name, vendor, utilization %, dedicated VRAM used/total, temperature) on every frame while staying 100% backward-compatible with older `.rtflight.json` recordings. Switch directly in the Flight Recorder toolbar (or Global Settings) between **Combined** (color-coded multi-GPU overlay on the main timeline with per-GPU toggle chips and peak summary cards) and **Separate** (synchronized per-GPU Utilization % + VRAM % timeline strips with dashed spike threshold lines and `Peak` / `Spike` jump buttons).
- **Per-GPU Spike Checks & Filtering** — independent spike detection for every GPU covering sustained high load (configurable `GPU Spike Marker (%)`, default `90%`), sudden load bursts (per-GPU EMA jump detector), and high VRAM pressure (`≥ 92%`). Added per-GPU spike filter dropdown (`All Spikes`, `All GPUs`, `GPU 0 …`, `GPU 1 …`, `CPU`, `Memory`, `Net/Disk`, `Bookmarks`), color-coded spike pins (`Load`, `Burst`, `VRAM`), and per-GPU breakdown cards in every frame snapshot.
- **Optional Local Documents Archive for Flight Recorder** — opt-in persistent archive stored in the OS Documents directory (`<Documents>/RustyTrace/FlightRecorderArchive` on Windows, Linux, and macOS) for post-hoc debugging. Automatically saves session checkpoints and rotates files (`sessions/flight_*.rtflight.json`), appends every spike/marker event to a cross-session `spike_events.jsonl` debugging log, maintains an `index.json` summary cache, enforces configurable retention days (`1–365 d`, default `14 d`) and storage cap (`20–4096 MB`, default `250 MB`), and includes an integrated **Archive Browser** (`Sessions` & filterable `Spike Events` tabs, 1-click `Inspect` frame jump, `Archive Buffer Now`, `Open Folder`, and non-destructive offline replay that keeps the live Flight Recorder capturing in the background).
- **System Tricorder `time_window` Legacy Export Parity** — exported `time_window` (`"3s"`, `"log"`, `"30s"`, `"120s"`, `"5m"`) to `~/.tricorder_layout.json` for seamless sync with standalone System Tricorder v2.8.1.

## [1.1.4] - 2026-12-07

### Fixed & Improved
- **System Tricorder v2.8.0 Parity & Multi-GPU VRAM Hardening** — replaced positional Windows Registry VRAM fallback with PCI DeviceId/name-matched entries querying both `HardwareInformation.qwMemorySize` and `HardwareInformation.MemorySize` while excluding virtual adapters and integrated GPUs (prevents recent Intel iGPU drivers' 27+ GB shared memory entry from corrupting discrete GPU VRAM); unified `round_vram_gb()` (`(gb - 0.05).ceil().max(1.0)`) across DXGI, Registry fallback, and NVML TCC; checked `AMD_IGPU_DEV_IDS` *before* `vram_gb >= 2.0` so Ryzen APUs with ≥ 2 GB BIOS UMA stay classified as iGPUs; accepted both `PDH_CSTATUS_VALID_DATA` (`0`) and `PDH_CSTATUS_NEW_DATA` (`1`) in Windows PDH array readers; added throttled slow-sensor warning logs; added `TB`/`TiB` parsing, `instinct`/`firepro` markers, and `dt == 0` CPU carry-forward on Linux.
- **Elevated System Tray & Logon Autostart Reliability** — called `ChangeWindowMessageFilterEx(MSGFLT_ALLOW)` for `TaskbarCreated` so elevated RustyTrace instances recover their tray icon after `explorer.exe` restarts; retried early-logon `Shell_NotifyIconW(NIM_ADD)` when Explorer's taskbar starts slightly later; handled `WM_QUERYENDSESSION`/`WM_ENDSESSION` so `close_to_tray` never blocks Windows shutdown or logoff; trimmed whitespace in `is_windows_hkcu_run_enabled()`; logged OS autostart register/remove operations in `rustytrace.log`; synced the autostart checkbox accurately with the live OS state.
- **Settings Autostart Unsaved Indicator & OBS Capture Tip** — added a visible amber **`UNSAVED — click Save & Apply`** pill, accent-highlighted **`Save & Apply *`** button, and cross-tab reminder on `About & Updates` so draft login autostart changes cannot be silently lost by closing the modal or switching tabs; added a concise OBS Studio Window Capture tip (`Windows 10 (1903+) [WGC]` + matching Admin privilege when RustyTrace is elevated) under Settings → Diagnostics.
- **Tricorder UI, Legacy Import/Export & Updater Hardening** — rendered `Live3s` hover crosshair tooltips on the unclipped `Order::Tooltip` layer; fixed legacy `~/.tricorder_layout.json` import to preserve dormant custom colors and clear `follow_app_theme`; clamped `min_row_h` / `MAX_TILE_ID_LEN` and included `global_collapsed`, `cpu_collapsed`, and `autostart_delay_secs` in legacy export; translated leftover German reset toast to English; fixed OS-accurate logo tooltip; hardened updater URL port validation (`443` only), rejected draft/prerelease `/releases/latest` payloads, added `Updater.lean` Phase 0 `current_exe.is_file()` backup guard, and deferred `.update-old` cleanup until 5 seconds after GUI startup.

## [1.1.3] - 2026-12-06

### Added
- **Elevated Windows Login Autostart (Task Scheduler)** — opt-in setting to register an official Windows Task Scheduler logon task (`\RustyTrace`, `LogonTrigger` bound to the user's SID, `InteractiveToken`, `RunLevel = HighestAvailable`, `ExecutionTimeLimit = PT0S`, normal `Priority = 5`, battery-friendly) via one-time UAC confirmation, so RustyTrace starts with Administrator privileges on sign-in with no repeated UAC prompt and removes any duplicate `HKCU\...\Run` entry.
- **Global Settings Autostart Section** — exposed full login autostart controls (`Start mode`, `Delay`, `Open directly in System Tricorder`, `Start as Administrator` on Windows, live `OFF` / `STANDARD` / `ADMIN TASK` status badge, tray tip, and `Program Files` security advisory) directly inside the top-right **Settings** modal as well as **System Tricorder → Options**.
- **Startup Apps Admin Hook Indicator** — `Startup Apps` now displays `LOGIN HOOK ON (ADMIN)` when backed by Task Scheduler and preserves elevated mode when updating `--run-startup-queue`.
- **Autostart CLI Flags & `setup.bat` Step** — added `--install-autostart`, `--install-autostart-admin`, and `--uninstall-autostart`, plus an optional `[4/4]` prompt in `setup.bat`.
- **Chrome-Style `About & Updates` in Global Settings** — moved the update button out of the System Tricorder toolbar into the global **Settings** window (`General` shortcut bar + dedicated `About & Updates` tab, also accessible by clicking the version number in the bottom status bar). Automatically checks GitHub Releases (`releases/latest`) on open, downloads the matching platform archive + `SHA256SUMS.txt` over HTTPS/TLS 1.2+ (allow-listed GitHub hosts verified before and after redirects), verifies pure-Rust FIPS 180-4 SHA-256, checks for archive path traversal / symlinks, smoke-tests `--help`, performs a rollback-safe executable swap, and shows a **Relaunch RustyTrace** button. Local Git checkouts additionally support one-click **Git Pull & Rebuild** (safely renaming the running Windows binary during `cargo build --release`).

## [1.1.2] - 2026-12-06

### Added
- **Delayed Autostart Sequence** (`startup_queue.json`) in Startup Apps: custom launch order (`▲`/`▼`), per-app time delays (`After Previous` chaining or `From Start` offsets), initial login grace wait, visual timeline preview, live countdown with `Skip Wait` / `Stop`, optional per-app CPU affinity on spawn, 1-click adoption from OS startup entries (`Delay +`), and CLI flags `--delay <secs>` / `--run-startup-queue`.
- **Physical-Core SMT/HT CPU Affinity** (`affinity_rules.json`): grouped physical/sibling thread layout in the CPU Affinity modal (Windows & Linux), `Physical Only (No SMT/HT)` preset & process right-click shortcut, P/E-core & half-core presets, and persistent auto-apply affinity rules.
- Public MIT release packaging, cross-platform CI & GitHub Release deployment workflows, and live README screenshots.

## [1.1.1] - 2026-12-06

### Fixed
- Tricorder P/E-core topology detection and HT/SMT sibling core pair grouping.

## [1.1.0] - 2026-12-06

### Fixed
- Clamped table widths cleanly when side inspector drawers are open.
- Cleaned up remaining missing font glyphs and expanded automated Mini-Mode tour coverage.

## [1.0.9] - 2026-12-06

### Added & Fixed
- Fixed Tricorder edit hint visibility.
- Added live OS end-to-end tests and expanded screenshot tour states.

## [1.0.8] - 2026-12-06

### Fixed
- Connections table layout, missing font glyphs, Flight Recorder toolbar overlap, Tricorder Scale-to-Fit behavior, and embedded Windows `VS_VERSION_INFO` metadata.

## [1.0.7] - 2026-12-06

### Added
- Task Manager OG–inspired per-disk oscilloscopes, VRAM/memory composition bar, hung-window `NOT RESPONDING` badges, parked core indicators, per-process Threads/Handles, cross-view jumps, keyboard shortcuts, context menus, Flight Recorder manual bookmark markers, and detailed shoutouts/attribution.

## [1.0.6] - 2026-12-06

### Added
- `O(k)` reverse-label `DomainSuffixTrie` (`=exact`, suffix, strict `*.wildcard`), literal-bucket `/regex/flags` index, rule conflict & shadowing detection, per-rule session hit counters, priority reordering, What-If rule simulator, TOML/JSON backup export/import, offline presets, and blocklist import (`hosts`, Adblock, plain domains, IP/CIDR).

## [1.0.5] - 2026-12-06

### Added
- `LISTEN`-matched inbound/outbound direction classification, port-to-service names, CNAME alias chain & TTL DNS cache parsing, Connection Detail Inspector drawer, and on-demand async traceroute.

## [1.0.4] - 2026-12-06

### Fixed
- Resolved core, telemetry, and UI edge cases, resource leaks, and persistence bugs.

## [1.0.3] - 2026-12-06

### Fixed
- Hardened firewall rule validation, FFI alignment, Windows system tray, PTR DNS lookup, and DPI/NaN guards.

## [1.0.2] - 2026-12-06

### Changed
- Removed redundant Tricorder version badge and refined UI/README copy.

## [1.0.1] - 2026-12-06

### Added
- Unified RustyTrace logo and multi-resolution icon across `.exe`, window, tray, UI, and `.rtrace` file association.

## [1.0.0] - 2026-12-05

### Added
- Cross-platform per-app/per-IP kernel firewall (Windows WFP, Linux `nftables` + cgroup v2, macOS `pfctl`), network monitor & interactive traffic graph, integrated 30 FPS System Tricorder, 10 vector graph styles, 5 WCAG AA themes, logarithmic peak-preserving time axis (`LogTimeSeries`), Flight Recorder, and 14-view System Monitor.
- Native Vulkan (`wgpu`) swapchain on Windows with automatic OpenGL (`glow`) fallback, detached no-console UAC GUI launcher (`RustyTrace.exe`), and live Debug Console (`F12`).
