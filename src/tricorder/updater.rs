//! Non-blocking Chrome-style update checker and rollback-safe installer for RustyTrace.
//!
//! Supports two installation modes cleanly without adding external HTTP/TLS crate dependencies:
//! 1. **Standalone prebuilt binaries** (GitHub Releases `DaWasteh/RustyTrace`):
//!    - Checks `https://api.github.com/repos/DaWasteh/RustyTrace/releases/latest` via native OS `curl`
//!      (TLS 1.2+, HTTPS-only, strict host allow-list verified both before and after redirects).
//!    - Downloads the matching platform archive (`RustyTrace-Windows-x64.zip`,
//!      `RustyTrace-Linux-x64.tar.gz`, `RustyTrace-macOS-arm64.tar.gz`, or
//!      `RustyTrace-macOS-x64.tar.gz`) **and** `SHA256SUMS.txt`.
//!    - Verifies the archive's SHA-256 digest using pure-Rust FIPS 180-4 SHA-256.
//!    - Audits every archive member against path traversal (`..`, absolute paths, drive prefixes)
//!      before extraction via native OS `tar`, rejects symlinks, and smoke-tests `--help`.
//!    - Performs a rollback-safe executable swap (`*.update-old` backup cleaned on next launch)
//!      and presents a Chrome-style **Relaunch** button.
//! 2. **Local Git checkouts** (verified via `Cargo.toml` containing `name = "rustytrace"`):
//!    - Checks both GitHub Releases and the configured Git remote (`git fetch --quiet`).
//!    - Supports one-click `git pull --ff-only --autostash` with optional `cargo build --release`
//!      and relaunch (safely renaming the running Windows executable during rebuild).

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const GITHUB_REPO_OWNER: &str = "DaWasteh";
pub const GITHUB_REPO_NAME: &str = "RustyTrace";
pub const GITHUB_REPO_URL: &str = "https://github.com/DaWasteh/RustyTrace";
pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/DaWasteh/RustyTrace/releases/latest";
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/DaWasteh/RustyTrace/releases";
pub const GITHUB_CHANGELOG_URL: &str =
    "https://github.com/DaWasteh/RustyTrace/blob/main/CHANGELOG.md";
pub const GITHUB_ISSUES_URL: &str = "https://github.com/DaWasteh/RustyTrace/issues";
pub const GITHUB_LICENSE_URL: &str = "https://github.com/DaWasteh/RustyTrace/blob/main/LICENSE";

const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const MAX_METADATA_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_ARCHIVE_BYTES: u64 = 150 * 1024 * 1024; // 150 MiB
const BACKUP_SUFFIX: &str = "update-old";
const STAGED_SUFFIX: &str = "update-new";

/// Metadata for the latest published GitHub Release and the current platform's archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub name: String,
    pub html_url: String,
    pub published_at: String,
    pub body: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: u64,
    pub checksums_url: Option<String>,
}

impl ReleaseInfo {
    /// True when both the matching platform archive and `SHA256SUMS.txt` are available for verified install.
    pub fn can_auto_install(&self) -> bool {
        self.asset_name.is_some() && self.asset_url.is_some() && self.checksums_url.is_some()
    }
}

/// Optional status of a local RustyTrace Git checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCheckoutInfo {
    pub repo_dir: PathBuf,
    pub branch: String,
    pub local_sha: String,
    pub remote_sha: String,
    pub behind_count: usize,
    pub ahead_count: usize,
    pub note: String,
}

/// Current state of the Chrome-style background update checker & installer.
#[derive(Debug, Clone)]
pub enum UpdateStatus {
    Idle,
    Checking {
        stage: String,
    },
    UpToDate {
        current_version: String,
        latest_tag: Option<String>,
        release_url: String,
        git_info: Option<GitCheckoutInfo>,
        checked_at: String,
    },
    UpdateAvailable {
        current_version: String,
        release: Option<ReleaseInfo>,
        git_info: Option<GitCheckoutInfo>,
        release_newer: bool,
        git_behind: usize,
        checked_at: String,
    },
    Installing {
        stage: String,
        progress: f32,
        detail: String,
    },
    ReadyToRelaunch {
        target_exe: PathBuf,
        new_version: String,
        message: String,
        used_git: bool,
    },
    Error {
        message: String,
        release_url: String,
        checked_at: String,
    },
}

/// Async handle shared by the global **Settings → About & Updates** screen.
pub struct UpdateChecker {
    status: Arc<Mutex<UpdateStatus>>,
}

impl Default for UpdateChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateChecker {
    pub fn new() -> Self {
        Self {
            status: Arc::new(Mutex::new(UpdateStatus::Idle)),
        }
    }

    pub fn status(&self) -> UpdateStatus {
        self.status
            .lock()
            .map(|g| g.clone())
            .unwrap_or(UpdateStatus::Idle)
    }

    pub fn is_busy(&self) -> bool {
        matches!(
            self.status(),
            UpdateStatus::Checking { .. } | UpdateStatus::Installing { .. }
        )
    }

    pub fn has_checked(&self) -> bool {
        !matches!(self.status(), UpdateStatus::Idle)
    }

    pub fn has_available_update(&self) -> bool {
        matches!(self.status(), UpdateStatus::UpdateAvailable { .. })
    }

    pub fn is_ready_to_relaunch(&self) -> bool {
        matches!(self.status(), UpdateStatus::ReadyToRelaunch { .. })
    }

    /// Override displayed status for deterministic offline screenshot tour states (`--capture-tour`).
    pub fn set_preview_status(&self, status: UpdateStatus) {
        if let Ok(mut g) = self.status.lock() {
            *g = status;
        }
    }

    /// Check GitHub Releases (and Git remote when running inside a checkout) in the background.
    pub fn start_check(&self) {
        if self.is_busy() {
            return;
        }
        set_status(
            &self.status,
            UpdateStatus::Checking {
                stage: "Checking GitHub Releases for updates…".to_string(),
            },
        );
        let slot = Arc::clone(&self.status);
        let slot_err = Arc::clone(&self.status);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-update-check".to_string())
            .spawn(move || {
                let res = perform_update_check(&slot);
                set_status(&slot, res);
            })
        {
            set_status(
                &slot_err,
                UpdateStatus::Error {
                    message: format!("Failed to start update check thread: {e}"),
                    release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
                    checked_at: now_hms(),
                },
            );
        }
    }

    /// Download, SHA-256 verify, extract, smoke-test, and stage a GitHub Release binary update.
    pub fn start_install_release(&self, release: ReleaseInfo) {
        if self.is_busy() {
            return;
        }
        set_status(
            &self.status,
            UpdateStatus::Installing {
                stage: "Preparing verified release download…".to_string(),
                progress: 0.05,
                detail: release.tag_name.clone(),
            },
        );
        let slot = Arc::clone(&self.status);
        let slot_err = Arc::clone(&self.status);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-update-install".to_string())
            .spawn(move || {
                let res = install_github_release(&slot, &release);
                set_status(&slot, res);
            })
        {
            set_status(
                &slot_err,
                UpdateStatus::Error {
                    message: format!("Failed to start update installer thread: {e}"),
                    release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
                    checked_at: now_hms(),
                },
            );
        }
    }

    /// Update a local Git checkout via `git pull --ff-only --autostash` and optional `cargo build --release`.
    pub fn start_git_update(&self, rebuild: bool) {
        if self.is_busy() {
            return;
        }
        set_status(
            &self.status,
            UpdateStatus::Installing {
                stage: "Pulling latest commits (git pull --ff-only)…".to_string(),
                progress: 0.15,
                detail: if rebuild {
                    "Will rebuild release binary afterwards".to_string()
                } else {
                    "Source pull only".to_string()
                },
            },
        );
        let slot = Arc::clone(&self.status);
        let slot_err = Arc::clone(&self.status);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-git-update".to_string())
            .spawn(move || {
                let res = perform_git_update(&slot, rebuild);
                set_status(&slot, res);
            })
        {
            set_status(
                &slot_err,
                UpdateStatus::Error {
                    message: format!("Failed to start git update thread: {e}"),
                    release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
                    checked_at: now_hms(),
                },
            );
        }
    }
}

fn set_status(slot: &Arc<Mutex<UpdateStatus>>, value: UpdateStatus) {
    if let Ok(mut g) = slot.lock() {
        *g = value;
    }
}

fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

// ── Pure Version, URL, Archive & SHA-256 Helpers ────────────────────────────

/// Parse a semantic version string like `"v1.2.3"` or `"1.0.0-rc1"` into `(major, minor, patch)`.
pub fn parse_version_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let mut it = s.split('.');
    let major = it.next()?.parse::<u32>().ok()?;
    let minor = it.next()?.parse::<u32>().ok()?;
    let patch_part = it.next()?.split(['-', '+']).next()?;
    let patch = patch_part.parse::<u32>().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Return `true` when `candidate` is strictly newer than `current` (by `(major, minor, patch)`).
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_version_tuple(current), parse_version_tuple(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Validate that an HTTPS update URL targets an allow-listed GitHub host with no embedded credentials.
pub fn validate_update_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Update URL contains invalid whitespace or control characters.".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "Only HTTPS update URLs are allowed.".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Update URL is missing a host.".to_string());
    }
    if authority.contains('@') {
        return Err("URLs with credentials are not allowed.".to_string());
    }
    let (host_raw, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port_opt {
        if port != "443" {
            return Err(format!("Disallowed update port: {port} (only 443 is permitted)."));
        }
    }
    let host = host_raw.to_ascii_lowercase();
    if ALLOWED_UPDATE_HOSTS.contains(&host.as_str()) {
        Ok(trimmed.to_string())
    } else {
        Err(format!("Disallowed update host: {host}"))
    }
}

/// Expected GitHub Release asset archive name for a given `(std::env::consts::OS, ARCH)`.
pub fn expected_release_asset_name(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("windows", "x86_64") => Some("RustyTrace-Windows-x64.zip"),
        ("linux", "x86_64") => Some("RustyTrace-Linux-x64.tar.gz"),
        ("macos", "aarch64") => Some("RustyTrace-macOS-arm64.tar.gz"),
        ("macos", "x86_64") => Some("RustyTrace-macOS-x64.tar.gz"),
        _ => None,
    }
}

/// Parse the JSON payload returned by GitHub's `/releases/latest` endpoint.
pub fn parse_github_release_json(body: &str, os: &str, arch: &str) -> Result<ReleaseInfo, String> {
    let val: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| format!("Invalid JSON from GitHub Releases API: {e}"))?;
    if val.get("draft").and_then(|v| v.as_bool()) == Some(true) {
        return Err("Ignoring draft GitHub release.".to_string());
    }
    if val.get("prerelease").and_then(|v| v.as_bool()) == Some(true) {
        return Err("Ignoring pre-release GitHub release.".to_string());
    }
    let tag_name = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub release response is missing 'tag_name'.".to_string())?
        .to_string();
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .to_string();
    let raw_html = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or(GITHUB_RELEASES_PAGE_URL);
    let html_url =
        validate_update_url(raw_html).unwrap_or_else(|_| GITHUB_RELEASES_PAGE_URL.to_string());
    let published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .get(..10)
        .unwrap_or("")
        .to_string();
    let release_body = val
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let wanted = expected_release_asset_name(os, arch);
    let mut asset_name = None;
    let mut asset_url = None;
    let mut asset_size = 0u64;
    let mut checksums_url = None;

    if let Some(assets) = val.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let Some(aname) = a.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(aurl) = a.get("browser_download_url").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(safe_url) = validate_update_url(aurl) else {
                continue;
            };
            if aname == "SHA256SUMS.txt" {
                checksums_url = Some(safe_url);
            } else if wanted.is_some_and(|w| w == aname) {
                asset_name = Some(aname.to_string());
                asset_url = Some(safe_url);
                asset_size = a.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            }
        }
    }

    Ok(ReleaseInfo {
        tag_name,
        name,
        html_url,
        published_at,
        body: release_body,
        asset_name,
        asset_url,
        asset_size,
        checksums_url,
    })
}

/// Extract the lowercase 64-character SHA-256 hex digest for `filename` from `SHA256SUMS.txt`.
pub fn parse_sha256sums(content: &str, filename: &str) -> Option<String> {
    let target = filename.trim();
    if target.is_empty() {
        return None;
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim();
        let entry_name = rest
            .strip_prefix('*')
            .unwrap_or(rest)
            .strip_prefix("./")
            .unwrap_or_else(|| rest.strip_prefix('*').unwrap_or(rest));
        let base_match = entry_name == target
            || entry_name.rsplit(['/', '\\']).next().is_some_and(|b| b == target);
        if base_match && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Reject dangerous archive member paths (zip-slip / tar-slip: absolute, drive-prefixed, or `..`).
pub fn validate_archive_entry_path(entry: &str) -> Result<(), String> {
    let s = entry.trim_end_matches(['\r', '\n']);
    if s.is_empty() || s.contains('\0') {
        return Err("Archive contains an empty or NUL-containing entry name.".to_string());
    }
    if s.starts_with('/') || s.starts_with('\\') {
        return Err(format!("Archive contains absolute path entry: '{s}'"));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("Archive contains drive-prefixed entry: '{s}'"));
    }
    for seg in s.split(['/', '\\']) {
        if seg == ".." {
            return Err(format!("Archive contains path traversal entry: '{s}'"));
        }
    }
    Ok(())
}

/// Compute SHA-256 hex digest (lowercase, 64 chars) in pure Rust (FIPS 180-4, zero dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Stream-compute the SHA-256 hex digest of a file on disk.
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Could not open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            out.push_str(&format!("{word:08x}"));
        }
        out
    }
}

/// Best-effort cleanup of `<current_exe>.update-old` / `.update-new` left over after a self-update relaunch.
pub fn cleanup_stale_update_backup() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old = sibling_with_suffix(&exe, BACKUP_SUFFIX);
    if old.is_file() {
        let _ = std::fs::remove_file(&old);
    }
    let staged = sibling_with_suffix(&exe, STAGED_SUFFIX);
    if staged.is_file() {
        let _ = std::fs::remove_file(&staged);
    }
}

fn sibling_with_suffix(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.as_os_str().to_os_string();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// Spawn the newly installed executable detached (on Windows, automatically inherits Administrator
/// elevation when the current process is already elevated).
pub fn relaunch_binary(target: &Path) -> Result<(), String> {
    if !target.is_file() {
        return Err(format!("Updated executable not found: {}", target.display()));
    }
    let mut cmd = Command::new(target);
    if let Some(parent) = target.parent() {
        cmd.current_dir(parent);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to relaunch {}: {e}", target.display()))
}

// ── Git Checkout Discovery & Subprocess Runners ─────────────────────────────

/// Locate the parent directory that is a RustyTrace Git checkout.
pub fn find_rustytrace_git_checkout() -> Option<PathBuf> {
    let mut starts = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            starts.push(p.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    for start in starts {
        let mut cur: Option<&Path> = Some(start.as_path());
        for _ in 0..6 {
            let Some(dir) = cur else { break };
            if dir.join(".git").exists() && is_rustytrace_repo(dir) {
                return Some(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    None
}

fn is_rustytrace_repo(dir: &Path) -> bool {
    let cargo = dir.join("Cargo.toml");
    std::fs::read_to_string(cargo)
        .map(|t| t.contains("name = \"rustytrace\""))
        .unwrap_or(false)
}

fn run_cmd_with_timeout(
    program: &OsStr,
    args: &[&OsStr],
    cwd: Option<&Path>,
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> Result<(String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to run '{}': {e}", Path::new(program).display()))?;
    // Drain stdout & stderr concurrently so large outputs (e.g. `cargo build --release`)
    // never fill the OS pipe buffer and deadlock `try_wait()`.
    let stdout_reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_reader {
                    let _ = h.join();
                }
                if let Some(h) = stderr_reader {
                    let _ = h.join();
                }
                return Err(format!(
                    "'{}' timed out after {}s",
                    Path::new(program).display(),
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("Failed while waiting for process: {e}")),
        }
    };
    let stdout_bytes = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    if status.success() {
        Ok((stdout, stderr))
    } else {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit code {:?}", status.code())
        };
        Err(detail)
    }
}

fn curl_executable() -> PathBuf {
    #[cfg(windows)]
    {
        crate::platform::windows_system32_exe("curl.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("curl")
    }
}

fn tar_executable() -> PathBuf {
    #[cfg(windows)]
    {
        crate::platform::windows_system32_exe("tar.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("tar")
    }
}

/// Download an HTTPS URL directly to `dest`, validating both source and final redirect URLs
/// against `ALLOWED_UPDATE_HOSTS` and enforcing `max_bytes`.
fn download_https_file(
    url: &str,
    dest: &Path,
    accept_header: Option<&str>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<u64, String> {
    let safe_url = validate_update_url(url)?;
    let curl = curl_executable();
    let ua = format!("RustyTrace/{}", env!("CARGO_PKG_VERSION"));
    let timeout_str = timeout.as_secs().max(5).to_string();
    let mut owned: Vec<String> = vec![
        "--proto".into(),
        "=https".into(),
        "--tlsv1.2".into(),
        "--location".into(),
        "--max-redirs".into(),
        "5".into(),
        "--connect-timeout".into(),
        "12".into(),
        "--max-time".into(),
        timeout_str,
        "--fail".into(),
        "--silent".into(),
        "--show-error".into(),
        "--user-agent".into(),
        ua,
    ];
    if let Some(accept) = accept_header {
        owned.push("--header".into());
        owned.push(format!("Accept: {accept}"));
        owned.push("--header".into());
        owned.push("X-GitHub-Api-Version: 2022-11-28".into());
    }
    owned.push("--write-out".into());
    owned.push("%{url_effective}".into());
    owned.push("--output".into());

    let mut args: Vec<&OsStr> = owned.iter().map(OsStr::new).collect();
    args.push(dest.as_os_str());
    args.push(OsStr::new(&safe_url));

    let (effective_url, _) = run_cmd_with_timeout(
        curl.as_os_str(),
        &args,
        None,
        timeout + Duration::from_secs(5),
        &[],
    )
    .map_err(|e| format!("HTTPS download failed: {e}"))?;

    let eff = effective_url.trim();
    if !eff.is_empty() {
        if let Err(e) = validate_update_url(eff) {
            let _ = std::fs::remove_file(dest);
            return Err(format!("Blocked unexpected redirect target: {e}"));
        }
    }

    let meta = std::fs::metadata(dest)
        .map_err(|e| format!("Downloaded file missing ({}): {e}", dest.display()))?;
    let size = meta.len();
    if size == 0 {
        let _ = std::fs::remove_file(dest);
        return Err("Downloaded file was empty.".to_string());
    }
    if size > max_bytes {
        let _ = std::fs::remove_file(dest);
        return Err(format!(
            "Downloaded file exceeds safety limit ({size} > {max_bytes} bytes)."
        ));
    }
    Ok(size)
}

fn fetch_https_text(
    url: &str,
    accept_header: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!(
        "rustytrace_http_{}_{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let dl = download_https_file(url, &tmp, accept_header, timeout, MAX_METADATA_BYTES);
    let read_res = dl.and_then(|_| {
        std::fs::read_to_string(&tmp)
            .map_err(|e| format!("Failed reading downloaded UTF-8 response: {e}"))
    });
    let _ = std::fs::remove_file(&tmp);
    read_res
}

fn run_git(repo: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let (stdout, _) = run_cmd_with_timeout(
        OsStr::new("git"),
        &os_args,
        Some(repo),
        timeout,
        &[
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GCM_INTERACTIVE", "never"),
        ],
    )?;
    Ok(stdout.trim().to_string())
}

fn short_sha(s: &str) -> String {
    s.chars().take(7).collect()
}

fn inspect_git_checkout() -> Option<GitCheckoutInfo> {
    let repo = find_rustytrace_git_checkout()?;
    let branch = run_git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"], Duration::from_secs(10))
        .unwrap_or_else(|_| "detached".to_string());
    let local_sha = run_git(&repo, &["rev-parse", "HEAD"], Duration::from_secs(10))
        .map(|s| short_sha(&s))
        .unwrap_or_default();

    let remotes = run_git(&repo, &["remote"], Duration::from_secs(10)).unwrap_or_default();
    if remotes.trim().is_empty() {
        return Some(GitCheckoutInfo {
            repo_dir: repo,
            branch,
            local_sha,
            remote_sha: String::new(),
            behind_count: 0,
            ahead_count: 0,
            note: "No Git remote configured.".to_string(),
        });
    }

    if let Err(e) = run_git(&repo, &["fetch", "--quiet"], Duration::from_secs(20)) {
        return Some(GitCheckoutInfo {
            repo_dir: repo,
            branch,
            local_sha,
            remote_sha: String::new(),
            behind_count: 0,
            ahead_count: 0,
            note: format!("git fetch skipped: {e}"),
        });
    }

    let Ok(remote_full) = run_git(&repo, &["rev-parse", "@{u}"], Duration::from_secs(10)) else {
        return Some(GitCheckoutInfo {
            repo_dir: repo,
            branch,
            local_sha,
            remote_sha: String::new(),
            behind_count: 0,
            ahead_count: 0,
            note: "No upstream tracking branch configured.".to_string(),
        });
    };
    let remote_sha = short_sha(&remote_full);
    let behind: usize = run_git(
        &repo,
        &["rev-list", "--count", "HEAD..@{u}"],
        Duration::from_secs(10),
    )
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);
    let ahead: usize = run_git(
        &repo,
        &["rev-list", "--count", "@{u}..HEAD"],
        Duration::from_secs(10),
    )
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);

    let note = if behind > 0 {
        format!("{behind} new commit(s) available ({local_sha} -> {remote_sha})")
    } else if ahead > 0 {
        format!("Up to date with remote ({ahead} local commit(s) ahead)")
    } else {
        format!("Up to date ({branch} @ {local_sha})")
    };

    Some(GitCheckoutInfo {
        repo_dir: repo,
        branch,
        local_sha,
        remote_sha,
        behind_count: behind,
        ahead_count: ahead,
        note,
    })
}

fn perform_update_check(slot: &Arc<Mutex<UpdateStatus>>) -> UpdateStatus {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let release_res = fetch_https_text(
        GITHUB_RELEASES_API_URL,
        Some("application/vnd.github+json"),
        Duration::from_secs(20),
    )
    .and_then(|body| {
        parse_github_release_json(&body, std::env::consts::OS, std::env::consts::ARCH)
    });

    let git_info = if find_rustytrace_git_checkout().is_some() {
        set_status(
            slot,
            UpdateStatus::Checking {
                stage: "Checking local Git remote…".to_string(),
            },
        );
        inspect_git_checkout()
    } else {
        None
    };

    let checked_at = now_hms();
    let git_behind = git_info.as_ref().map_or(0, |g| g.behind_count);

    match release_res {
        Ok(rel) => {
            let release_newer = is_newer_version(&current, &rel.tag_name);
            if release_newer || git_behind > 0 {
                UpdateStatus::UpdateAvailable {
                    current_version: current,
                    release: Some(rel),
                    git_info,
                    release_newer,
                    git_behind,
                    checked_at,
                }
            } else {
                UpdateStatus::UpToDate {
                    current_version: current,
                    latest_tag: Some(rel.tag_name),
                    release_url: rel.html_url,
                    git_info,
                    checked_at,
                }
            }
        }
        Err(api_err) => {
            if let Some(gi) = git_info {
                if gi.behind_count > 0 {
                    return UpdateStatus::UpdateAvailable {
                        current_version: current,
                        release: None,
                        git_behind: gi.behind_count,
                        git_info: Some(gi),
                        release_newer: false,
                        checked_at,
                    };
                }
                if !gi.remote_sha.is_empty() {
                    return UpdateStatus::UpToDate {
                        current_version: current,
                        latest_tag: None,
                        release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
                        git_info: Some(gi),
                        checked_at,
                    };
                }
            }
            UpdateStatus::Error {
                message: format!("Could not check GitHub Releases:\n{api_err}"),
                release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
                checked_at,
            }
        }
    }
}

// ── Verified GitHub Release Installer ───────────────────────────────────────

fn find_extracted_binary(root: &Path, depth: usize) -> Option<PathBuf> {
    if depth > 3 {
        return None;
    }
    let entries = std::fs::read_dir(root).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            #[cfg(windows)]
            let matches = name.eq_ignore_ascii_case("rustytrace.exe");
            #[cfg(not(windows))]
            let matches = name == "rustytrace";
            if matches && meta.len() > 0 {
                return Some(path);
            }
        } else if meta.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_extracted_binary(&sub, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn install_github_release(slot: &Arc<Mutex<UpdateStatus>>, release: &ReleaseInfo) -> UpdateStatus {
    let fail = |msg: String| UpdateStatus::Error {
        message: msg,
        release_url: release.html_url.clone(),
        checked_at: now_hms(),
    };

    let (Some(asset_name), Some(asset_url), Some(checksums_url)) = (
        release.asset_name.as_deref(),
        release.asset_url.as_deref(),
        release.checksums_url.as_deref(),
    ) else {
        return fail(format!(
            "No verified release archive + SHA256SUMS.txt found for {} / {}. Download manually from GitHub Releases.",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    };

    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return fail(format!("Could not determine current executable path: {e}")),
    };

    let work_dir = std::env::temp_dir().join(format!(
        "rustytrace_update_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    if let Err(e) = std::fs::create_dir_all(&work_dir) {
        return fail(format!("Could not create temp update folder: {e}"));
    }

    let result = (|| -> Result<PathBuf, String> {
        // 1. Download SHA256SUMS.txt
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: "Downloading SHA256SUMS.txt…".to_string(),
                progress: 0.12,
                detail: release.tag_name.clone(),
            },
        );
        let sums_text = fetch_https_text(checksums_url, None, Duration::from_secs(25))?;
        let expected_sha = parse_sha256sums(&sums_text, asset_name).ok_or_else(|| {
            format!("SHA256SUMS.txt does not contain a valid SHA-256 entry for '{asset_name}'.")
        })?;

        // 2. Download platform release archive
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: format!("Downloading {asset_name}…"),
                progress: 0.30,
                detail: if release.asset_size > 0 {
                    format!("{:.2} MB", release.asset_size as f64 / (1024.0 * 1024.0))
                } else {
                    release.tag_name.clone()
                },
            },
        );
        let archive_path = work_dir.join(asset_name);
        download_https_file(
            asset_url,
            &archive_path,
            None,
            Duration::from_secs(180),
            MAX_ARCHIVE_BYTES,
        )?;

        // 3. Verify SHA-256 checksum
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: "Verifying SHA-256 checksum…".to_string(),
                progress: 0.62,
                detail: format!("Expected {}…", &expected_sha[..16]),
            },
        );
        let actual_sha = sha256_file_hex(&archive_path)?;
        if actual_sha != expected_sha {
            return Err(format!(
                "SHA-256 verification FAILED for {asset_name}!\nExpected: {expected_sha}\nActual:   {actual_sha}\nUpdate aborted for safety."
            ));
        }

        // 4. Inspect archive entries (zip-slip protection) & extract
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: "Inspecting & extracting archive…".to_string(),
                progress: 0.76,
                detail: asset_name.to_string(),
            },
        );
        let tar = tar_executable();
        let (listing, _) = run_cmd_with_timeout(
            tar.as_os_str(),
            &[OsStr::new("-tf"), archive_path.as_os_str()],
            None,
            Duration::from_secs(30),
            &[],
        )
        .map_err(|e| format!("Failed inspecting archive entries: {e}"))?;
        let mut entry_count = 0usize;
        for line in listing.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_archive_entry_path(trimmed)?;
            entry_count += 1;
        }
        if entry_count == 0 {
            return Err("Downloaded release archive is empty.".to_string());
        }

        let extract_dir = work_dir.join("extracted");
        std::fs::create_dir_all(&extract_dir)
            .map_err(|e| format!("Could not create extract directory: {e}"))?;
        run_cmd_with_timeout(
            tar.as_os_str(),
            &[
                OsStr::new("-xf"),
                archive_path.as_os_str(),
                OsStr::new("-C"),
                extract_dir.as_os_str(),
            ],
            None,
            Duration::from_secs(60),
            &[],
        )
        .map_err(|e| format!("Failed extracting release archive: {e}"))?;

        let extracted_bin = find_extracted_binary(&extract_dir, 0).ok_or_else(|| {
            format!("Extracted archive '{asset_name}' did not contain the RustyTrace executable.")
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&extracted_bin)
                .map_err(|e| format!("stat extracted binary failed: {e}"))?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&extracted_bin, perms)
                .map_err(|e| format!("chmod extracted binary failed: {e}"))?;
        }

        // 5. Smoke-test newly extracted executable before touching current binary
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: "Smoke-testing new binary (--help)…".to_string(),
                progress: 0.88,
                detail: extracted_bin
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            },
        );
        run_cmd_with_timeout(
            extracted_bin.as_os_str(),
            &[OsStr::new("--help")],
            None,
            Duration::from_secs(15),
            &[],
        )
        .map_err(|e| format!("Smoke-test of downloaded binary failed: {e}"))?;

        // 6. Rollback-safe swap into place
        set_status(
            slot,
            UpdateStatus::Installing {
                stage: "Installing update (rollback-safe)…".to_string(),
                progress: 0.96,
                detail: current_exe.display().to_string(),
            },
        );
        swap_executable_atomically(&current_exe, &extracted_bin)?;
        Ok(current_exe.clone())
    })();

    let _ = std::fs::remove_dir_all(&work_dir);

    match result {
        Ok(target_exe) => UpdateStatus::ReadyToRelaunch {
            target_exe,
            new_version: release.tag_name.clone(),
            message: format!(
                "RustyTrace {} downloaded, SHA-256 verified, and installed.\nRelaunch to finish updating. Your settings, rules, and layout are preserved.",
                release.tag_name
            ),
            used_git: false,
        },
        Err(msg) => fail(msg),
    }
}

fn swap_executable_atomically(current_exe: &Path, new_binary: &Path) -> Result<(), String> {
    let staged = sibling_with_suffix(current_exe, STAGED_SUFFIX);
    let backup = sibling_with_suffix(current_exe, BACKUP_SUFFIX);

    let _ = std::fs::remove_file(&staged);
    if let Err(e) = std::fs::copy(new_binary, &staged) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(format!(
                "Write access denied in '{}'.\nClick 'Elevate (Admin)' in the top bar first (or run with sudo) to update in a protected folder.",
                current_exe
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| current_exe.display().to_string())
            ));
        }
        return Err(format!("Could not stage updated binary: {e}"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&staged) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(&staged, perms);
        }
    }

    // Phase 0 crash-safety guard (mirrors System Tricorder Updater.lean):
    // never delete an existing rollback backup unless `current_exe` is still present on disk.
    if current_exe.is_file() {
        let _ = std::fs::remove_file(&backup);
    }

    #[cfg(windows)]
    {
        // Windows blocks overwriting a running .exe, but permits renaming it inside the same directory.
        std::fs::rename(current_exe, &backup).map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("Could not back up running executable: {e}")
        })?;
        if let Err(e) = std::fs::rename(&staged, current_exe) {
            let _ = std::fs::rename(&backup, current_exe);
            let _ = std::fs::remove_file(&staged);
            return Err(format!(
                "Could not move updated executable into place (rolled back): {e}"
            ));
        }
    }

    #[cfg(not(windows))]
    {
        let _ = std::fs::copy(current_exe, &backup);
        if let Err(e) = std::fs::rename(&staged, current_exe) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("Could not replace executable atomically: {e}"));
        }
    }

    Ok(())
}

// ── Git Checkout Pull & Optional Rebuild ────────────────────────────────────

fn perform_git_update(slot: &Arc<Mutex<UpdateStatus>>, rebuild: bool) -> UpdateStatus {
    let fail = |msg: String| UpdateStatus::Error {
        message: msg,
        release_url: GITHUB_RELEASES_PAGE_URL.to_string(),
        checked_at: now_hms(),
    };

    let Some(repo) = find_rustytrace_git_checkout() else {
        return fail("No local RustyTrace Git checkout found.".to_string());
    };

    let pull_out = match run_git(
        &repo,
        &["pull", "--ff-only", "--autostash"],
        Duration::from_secs(45),
    ) {
        Ok(o) => o,
        Err(e) => return fail(format!("git pull --ff-only failed:\n{e}")),
    };
    let new_sha = run_git(&repo, &["rev-parse", "HEAD"], Duration::from_secs(10))
        .map(|s| short_sha(&s))
        .unwrap_or_default();

    #[cfg(windows)]
    let current_exe = std::env::current_exe()
        .unwrap_or_else(|_| repo.join("target").join("release").join("rustytrace.exe"));

    if !rebuild {
        return UpdateStatus::UpToDate {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_tag: Some(format!("git@{new_sha}")),
            release_url: GITHUB_REPO_URL.to_string(),
            git_info: Some(GitCheckoutInfo {
                repo_dir: repo,
                branch: "main".to_string(),
                local_sha: new_sha.clone(),
                remote_sha: new_sha,
                behind_count: 0,
                ahead_count: 0,
                note: format!("Pulled ({pull_out}). Run 'cargo build --release' to rebuild."),
            }),
            checked_at: now_hms(),
        };
    }

    set_status(
        slot,
        UpdateStatus::Installing {
            stage: "Building updated release binary (cargo build --release)…".to_string(),
            progress: 0.55,
            detail: format!("HEAD @ {new_sha} — this may take a few minutes"),
        },
    );

    #[cfg(windows)]
    let renamed_running_backup: Option<PathBuf> = {
        let rel_exe = repo.join("target").join("release").join("rustytrace.exe");
        let is_same = std::fs::canonicalize(&current_exe)
            .ok()
            .zip(std::fs::canonicalize(&rel_exe).ok())
            .is_some_and(|(a, b)| {
                a.to_string_lossy()
                    .eq_ignore_ascii_case(&b.to_string_lossy())
            });
        if is_same {
            let bak = sibling_with_suffix(&rel_exe, BACKUP_SUFFIX);
            let _ = std::fs::remove_file(&bak);
            if std::fs::rename(&rel_exe, &bak).is_ok() {
                Some(bak)
            } else {
                None
            }
        } else {
            None
        }
    };

    let build_res = run_cmd_with_timeout(
        OsStr::new("cargo"),
        &[OsStr::new("build"), OsStr::new("--release")],
        Some(&repo),
        Duration::from_secs(600),
        &[],
    );

    if let Err(e) = build_res {
        #[cfg(windows)]
        if let Some(bak) = renamed_running_backup {
            let rel_exe = repo.join("target").join("release").join("rustytrace.exe");
            if !rel_exe.exists() {
                let _ = std::fs::rename(&bak, &rel_exe);
            }
        }
        return fail(format!(
            "Source updated to {new_sha}, but 'cargo build --release' failed:\n{e}"
        ));
    }

    #[cfg(windows)]
    {
        let built_launcher = repo
            .join("target")
            .join("release")
            .join("rustytrace-launcher.exe");
        if built_launcher.is_file() {
            let _ = std::fs::copy(&built_launcher, repo.join("RustyTrace.exe"));
        }
        let target_exe = repo.join("target").join("release").join("rustytrace.exe");
        return UpdateStatus::ReadyToRelaunch {
            target_exe,
            new_version: format!("git@{new_sha}"),
            message: format!(
                "Updated Git checkout to {new_sha} and rebuilt target\\release\\rustytrace.exe.\nRelaunch to run the new build."
            ),
            used_git: true,
        };
    }

    #[cfg(not(windows))]
    {
        let target_exe = repo.join("target").join("release").join("rustytrace");
        UpdateStatus::ReadyToRelaunch {
            target_exe,
            new_version: format!("git@{new_sha}"),
            message: format!(
                "Updated Git checkout to {new_sha} and rebuilt target/release/rustytrace.\nRelaunch to run the new build."
            ),
            used_git: true,
        }
    }
}
