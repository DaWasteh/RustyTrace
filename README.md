# RustyTrace

Pure Rust network traffic monitoring and process filtering using Windows Filtering Platform (WFP).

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
│   └── service/          # Windows service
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

## Features

- Real-time network flow monitoring
- Process-based network filtering
- Encryption detection (TLS, SSH, WireGuard)
- Web traffic analysis (HTTP, HTTPS)
- Rule-based access control
- Windows service support
- ZeroMQ IPC for component communication

## Migration from NetTracerPyC

| Component | Python/C++ | Rust |
|-----------|------------|------|
| GUI | PyQt6 | egui |
| WFP Backend | C++ DLL | windows-rs |
| IPC | ZeroMQ | zeromq crate |
| Service | pywin32 | sc.exe / Service API |
| Process Enum | psutil | windows-rs |

## License

MIT
