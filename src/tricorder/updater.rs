//! Non-blocking Git update check and pull helper for RustyTrace.
//!
//! Only inspects/updates the running RustyTrace checkout (verified via `Cargo.toml`
//! containing `name = "rustytrace"`), never mutates external repositories.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Current state of the background update check / pull worker.
#[derive(Debug, Clone)]
pub enum UpdateStatus {
    Idle,
    Checking,
    Pulling,
    Result {
        ok: bool,
        can_pull: bool,
        branch: String,
        local_sha: String,
        remote_sha: String,
        behind_count: usize,
        message: String,
    },
}

/// Async handle polled by the Tricorder header `⬇ Update` button.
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
        matches!(self.status(), UpdateStatus::Checking | UpdateStatus::Pulling)
    }

    pub fn start_check(&self) {
        if self.is_busy() {
            return;
        }
        if let Ok(mut g) = self.status.lock() {
            *g = UpdateStatus::Checking;
        }
        let slot = Arc::clone(&self.status);
        let slot_err = Arc::clone(&self.status);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-update-check".to_string())
            .spawn(move || {
                let res = check_git_checkout();
                if let Ok(mut g) = slot.lock() {
                    *g = res;
                }
            })
        {
            if let Ok(mut g) = slot_err.lock() {
                *g = UpdateStatus::Result {
                    ok: false,
                    can_pull: false,
                    branch: String::new(),
                    local_sha: String::new(),
                    remote_sha: String::new(),
                    behind_count: 0,
                    message: format!("Failed to start update check thread: {e}"),
                };
            }
        }
    }

    pub fn start_pull(&self) {
        if self.is_busy() {
            return;
        }
        if let Ok(mut g) = self.status.lock() {
            *g = UpdateStatus::Pulling;
        }
        let slot = Arc::clone(&self.status);
        let slot_err = Arc::clone(&self.status);
        if let Err(e) = std::thread::Builder::new()
            .name("rt-update-pull".to_string())
            .spawn(move || {
                let res = pull_git_checkout();
                if let Ok(mut g) = slot.lock() {
                    *g = res;
                }
            })
        {
            if let Ok(mut g) = slot_err.lock() {
                *g = UpdateStatus::Result {
                    ok: false,
                    can_pull: false,
                    branch: String::new(),
                    local_sha: String::new(),
                    remote_sha: String::new(),
                    behind_count: 0,
                    message: format!("Failed to start git pull thread: {e}"),
                };
            }
        }
    }
}

/// Parse a semantic version string like `"v1.2.3"` or `"1.0.0"` into `(major, minor, patch)`.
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

/// Validate that an HTTPS update URL targets an allow-listed GitHub host.
pub fn validate_update_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "Only HTTPS update URLs are allowed.".to_string())?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return Err("URLs with credentials are not allowed.".to_string());
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if ALLOWED_UPDATE_HOSTS.contains(&host.as_str()) {
        Ok(trimmed.to_string())
    } else {
        Err(format!("Disallowed update host: {host}"))
    }
}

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

fn run_git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(repo)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to run git: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("git command timed out after 20s".to_string());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(format!("Failed while waiting for git: {e}")),
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Failed to read git output: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if !err.is_empty() { err } else { stdout })
    }
}

fn short_sha(s: &str) -> String {
    s.chars().take(7).collect()
}

fn check_git_checkout() -> UpdateStatus {
    let Some(repo) = find_rustytrace_git_checkout() else {
        return UpdateStatus::Result {
            ok: true,
            can_pull: false,
            branch: String::new(),
            local_sha: String::new(),
            remote_sha: String::new(),
            behind_count: 0,
            message: format!(
                "RustyTrace v{}.\n\
                 Standalone binary detected — no local Git checkout found.",
                env!("CARGO_PKG_VERSION"),
            ),
        };
    };

    let branch = run_git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"])
        .unwrap_or_else(|_| "detached".to_string());
    let local_sha = run_git(&repo, &["rev-parse", "HEAD"])
        .map(|s| short_sha(&s))
        .unwrap_or_default();

    let remotes = run_git(&repo, &["remote"]).unwrap_or_default();
    if remotes.trim().is_empty() {
        return UpdateStatus::Result {
            ok: true,
            can_pull: false,
            branch: branch.clone(),
            local_sha: local_sha.clone(),
            remote_sha: String::new(),
            behind_count: 0,
            message: format!(
                "RustyTrace v{} ({branch} @ {local_sha}).\n\
                 No Git remote configured.",
                env!("CARGO_PKG_VERSION"),
            ),
        };
    }

    if let Err(e) = run_git(&repo, &["fetch", "--quiet"]) {
        return UpdateStatus::Result {
            ok: false,
            can_pull: false,
            branch,
            local_sha,
            remote_sha: String::new(),
            behind_count: 0,
            message: format!("Failed to fetch remote:\n{e}"),
        };
    }

    let Ok(remote_full) = run_git(&repo, &["rev-parse", "@{u}"]) else {
        return UpdateStatus::Result {
            ok: true,
            can_pull: false,
            branch: branch.clone(),
            local_sha: local_sha.clone(),
            remote_sha: String::new(),
            behind_count: 0,
            message: format!(
                "Branch '{branch}' ({local_sha}) has no upstream tracking branch."
            ),
        };
    };
    let remote_sha = short_sha(&remote_full);
    let behind: usize = run_git(&repo, &["rev-list", "--count", "HEAD..@{u}"])
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let ahead: usize = run_git(&repo, &["rev-list", "--count", "@{u}..HEAD"])
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if behind == 0 {
        let note = if ahead > 0 {
            format!(" ({ahead} local commit(s) ahead)")
        } else {
            String::new()
        };
        UpdateStatus::Result {
            ok: true,
            can_pull: false,
            branch: branch.clone(),
            local_sha: local_sha.clone(),
            remote_sha,
            behind_count: 0,
            message: format!("RustyTrace is up to date.{note}\nBranch: {branch} @ {local_sha}"),
        }
    } else {
        UpdateStatus::Result {
            ok: true,
            can_pull: true,
            branch: branch.clone(),
            local_sha: local_sha.clone(),
            remote_sha: remote_sha.clone(),
            behind_count: behind,
            message: format!(
                "{behind} new commit(s) available ({local_sha} → {remote_sha}).\n\
                 Click 'Git Pull (--ff-only)' to update, then rebuild with 'cargo build --release'."
            ),
        }
    }
}

fn pull_git_checkout() -> UpdateStatus {
    let Some(repo) = find_rustytrace_git_checkout() else {
        return UpdateStatus::Result {
            ok: false,
            can_pull: false,
            branch: String::new(),
            local_sha: String::new(),
            remote_sha: String::new(),
            behind_count: 0,
            message: "No RustyTrace Git checkout found.".to_string(),
        };
    };
    let branch = run_git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]).unwrap_or_default();
    match run_git(&repo, &["pull", "--ff-only", "--autostash"]) {
        Ok(out) => {
            let new_sha = run_git(&repo, &["rev-parse", "HEAD"])
                .map(|s| short_sha(&s))
                .unwrap_or_default();
            UpdateStatus::Result {
                ok: true,
                can_pull: false,
                branch,
                local_sha: new_sha.clone(),
                remote_sha: new_sha,
                behind_count: 0,
                message: format!(
                    "Source updated:\n{out}\n\n\
                     Run 'cargo build --release' and restart RustyTrace."
                ),
            }
        }
        Err(e) => {
            let cur_sha = run_git(&repo, &["rev-parse", "HEAD"])
                .map(|s| short_sha(&s))
                .unwrap_or_default();
            UpdateStatus::Result {
                ok: false,
                can_pull: false,
                branch,
                local_sha: cur_sha,
                remote_sha: String::new(),
                behind_count: 0,
                message: format!("git pull --ff-only failed:\n{e}"),
            }
        }
    }
}
