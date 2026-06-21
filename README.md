# RustyTrace

Pure Rust network traffic monitoring and process filtering using Windows Filtering Platform (WFP).

## 🙏 Special Thanks & Credits

### Big Shoutout to **[freak288](https://github.com/freak288)** 🎉

Ein riesiger Respekt an **[freak288](https://github.com/nextscript)** — ohne seine Arbeit hätte RustyTrace nicht mal einen Teil seiner besten Features!

Die Inspiration für zwei der neuen Kern-Features von RustyTrace kommt direkt aus seinen Python-Projekten:

| Feature | Inspiriert von | Link |
|---------|---------------|------|
| **DNS Name Resolution** aus Windows DNS Cache | [NetWatch-Map](https://github.com/nextscript/NetWatch-Map) | [github.com/nextscript/NetWatch-Map](https://github.com/nextscript/NetWatch-Map) |
| **DomainSuffixTrie + RegexIndex** Filter Engine | [PyGuardDNS](https://github.com/nextscript/PyGuardDNS) | [github.com/nextscript/PyGuardDNS](https://github.com/nextscript/PyGuardDNS) |

**Was freak288 geliefert hat:**
- 🌐 **DNS Cache Parsing** — Die komplette Logik zum Auslesen von `ipconfig /displaydns`, Priorisieren von Video/Streaming-Domains, Browser-Erkennung für DoH/DoT-hide-DNS und Provider-Inference aus IP-Ranges kommt aus [NetWatch-Map](https://github.com/nextscript/NetWatch-Map)
- 🛡️ **DomainSuffixTrie + RegexIndex** — Die performante O(k) Suffix-Matching Struktur, Literal-Bucket Pre-Filtering für Regex-Rules und die komplette Rule-Engine-Architektur von [PyGuardDNS](https://github.com/nextscript/PyGuardDNS)

Wenn du diese Projekte noch nicht kennst — check sie dir unbedingt an. freak288 hat hier unglaublich viel Power reingesteckt.

---

## Overview

RustyTrace is a complete Rust rewrite of NetTracerPyC, providing the same functionality with:

- **Pure Rust**: No Python or C++ dependencies
- **Native WFP**: Direct Windows API access via `windows` crate
- **Modern GUI**: egui-based immediate mode GUI
- **Async Runtime**: tokio for efficient async operations
- **Type Safety**: Rust's type system prevents entire classes of bugs
- **Performance**: Compiled to native code with zero GC pauses

## Architecture

```
RustyTrace/
├── src/
│   ├── main.rs           # Application entry point
│   ├── core/             # Business logic (EventBus, RuleEngine, FlowMetrics, etc.)
│   ├── ipc/              # ZeroMQ communication
│   ├── wfp/              # WFP backend (windows-rs)
│   ├── ui/               # egui GUI
│   ├── service/          # Windows service
│   ├── dns_cache.rs      # DNS cache parsing (from [NetWatch-Map](https://github.com/nextscript/NetWatch-Map) by freak288)
│   ├── suffix_trie.rs    # Domain suffix trie (from [PyGuardDNS](https://github.com/nextscript/PyGuardDNS) by freak288)
│   ├── trace_file.rs     # .rtrace file format
│   ├── elevation.rs      # UAC auto-elevation
│   └── winmanifest.rs    # Windows manifest embedding
└── Cargo.toml
```

## Build Requirements

- Rust 1.76+ (Edition 2021)
- Windows 10/11 (for WFP and GUI)
- Administrator rights for WFP operations

## Getting Started

```bash
# Clone the repository
git clone https://github.com/nettrace/rustytrace.git
cd rustytrace

# Build
cargo build

# Run GUI
cargo run

# Run Release
cargo run --release

# Run as service
cargo run -- --service

# Install service
cargo run -- --install-svc

# Uninstall service
cargo run -- --uninstall-svc

# Run tests
cargo test

# Lint
cargo clippy

# Format
cargo fmt
```

## Installation & File Association

```bat
# Run setup.bat as Administrator to install everything:
setup.bat

# This will:
# 1. Build the project
# 2. Register .rtrace file association
# 3. Create a Start Menu shortcut
```

## Features

### Network Monitoring
- Real-time network flow monitoring via WFP and IP Helper API
- Process-based network filtering (allow/block per process)
- Encryption detection (TLS, SSH, WireGuard)
- Web traffic analysis (HTTP, HTTPS)
- Rule-based access control

### Trace File Support (.rtrace)
- **Save network traces** to disk for later analysis
- **Open saved traces** by double-clicking `.rtrace` files
- **Auto-elevation**: Admin rights requested via UAC when opening traces
- JSON-based format with metadata (hostname, timestamp, flow count)

### DNS Name Resolution (from [NetWatch-Map](https://github.com/nextscript/NetWatch-Map) by freak288)
- Parses Windows DNS cache (`ipconfig /displaydns`) to map IPs to domain names
- Priority ranking for video/streaming services (YouTube, Netflix, Twitch, etc.)
- Browser process detection for DoH/DoT hidden DNS
- Provider inference from IP ranges when DNS is hidden

### Domain Suffix Trie + RegexIndex (from [PyGuardDNS](https://github.com/nextscript/PyGuardDNS) by freak288)
- O(k) domain suffix matching where k = number of domain labels
- Separate tries for exact, suffix, and wildcard rules
- Regex rule matching with literal bucket pre-filtering
- Efficient block/allow/rewrite lookups

### Auto-Elevation via UAC
- **Embedded Windows manifest** requests administrator privileges
- **Double-click any .rtrace file** → UAC prompt → app opens with admin rights
- **Shell integration** via `.rtrace` file association
- PowerShell-based elevation for reliable UAC triggering

### Windows Service Support
- Install as a Windows service for background monitoring
- Service control via `sc.exe` commands

## Usage

### Command Line
```
rustytrace                  Run GUI application
rustytrace --service        Run as Windows Service
rustytrace --install-svc    Install Windows Service
rustytrace --uninstall-svc  Uninstall Windows Service
rustytrace file.rtrace      Open a saved trace file
rustytrace --install-assoc  Register .rtrace file association
rustytrace --uninstall-assoc Unregister .rtrace file association
rustytrace --help           Show this help
```

### GUI Features
- **Network Flows**: Real-time flow table with protocol, direction, and process info
- **Processes**: Process list with network activity aggregation
- **Web Traffic**: HTTP/HTTPS traffic analysis
- **Access Rules**: Rule-based allow/block per process
- **Trace Viewer**: Load and analyze saved `.rtrace` files
- **Settings**: Refresh interval and display limits

## Migration from NetTracerPyC

| Component | Python/C++ | Rust |
|-----------|------------|------|
| GUI | PyQt6 | egui |
| WFP Backend | C++ DLL | windows-rs |
| IPC | ZeroMQ | zeromq crate |
| Service | pywin32 | sc.exe / Service API |
| Process Enum | psutil | windows-rs |
| DNS Cache | None | DNS cache parser from [NetWatch-Map](https://github.com/nextscript/NetWatch-Map) by freak288 |
| Domain Matching | Linear search | DomainSuffixTrie + RegexIndex from [PyGuardDNS](https://github.com/nextscript/PyGuardDNS) by freak288 |

## License

MIT
