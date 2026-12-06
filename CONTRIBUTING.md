# Contributing to RustyTrace

Contributions, bug reports, and feature suggestions are welcome!

## Prerequisites

- **Rust (stable)** via [rustup.rs](https://rustup.rs/)
- On **Linux (Ubuntu/Debian)**, install native GUI & build headers:
  ```bash
  sudo apt install build-essential pkg-config libxcb-render0-dev libxcb-shape0-dev \
      libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev libgl1-mesa-dev
  ```

## Development Workflow

```bash
# Build
cargo build --release

# Format & lint
cargo fmt --all -- --check
cargo clippy --all-targets

# Run tests
cargo test --all-targets
```

On Windows, copy `target\release\rustytrace-launcher.exe` to `RustyTrace.exe` (or run `setup.bat`) to launch detached with automatic UAC elevation.

## Guidelines

- Keep pull requests focused and tested across unit/integration tests where applicable.
- For UI changes, verify both **Dark** (`Obsidian Dark`) and **Light** (`Daylight Light`) themes for contrast, clipping, and overlap.
- Follow the repository's base-10 rollover versioning scheme (`1.0.9 → 1.1.0`, `1.9.9 → 2.0.0`).
- All contributions are licensed under the [MIT License](LICENSE).
