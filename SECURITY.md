# Security Policy

## Reporting a Vulnerability

Because RustyTrace interacts with OS kernel firewall backends (Windows Filtering Platform, Linux `nftables`, macOS `pfctl`) and can run with elevated privileges, please report security issues privately rather than opening a public issue.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/DaWasteh/RustyTrace/security/advisories/new) if enabled on the repository.
2. Include steps to reproduce, target OS/architecture, RustyTrace version (`Cargo.toml` / binary file version), and potential impact.

Reports will be reviewed on a best-effort basis and fixed before public disclosure whenever possible.

## Scope & Safety Notes

- Kernel firewall rule changes require Administrator (`Windows`) or `root` (`Linux`/`macOS`) privileges.
- Optional **elevated Windows login autostart** uses the official Windows Task Scheduler (`\RustyTrace`, `LogonTrigger`, `RunLevel = HighestAvailable`) configured once with UAC consent — never a UAC bypass or system-wide UAC relaxation. For defense-in-depth when enabling elevated autostart, install `RustyTrace.exe` in an admin-protected directory (such as `C:\Program Files\RustyTrace`) so non-elevated processes cannot replace the scheduled executable.
- Always run `--cleanup-firewall` if you want to purge all RustyTrace-managed kernel filters.
- Release binaries include `SHA256SUMS.txt` so downloads can be verified before execution. The built-in **Settings → About & Updates** installer enforces HTTPS (TLS 1.2+), restricts source and redirect URLs to official GitHub domains, refuses unsigned/mismatched `SHA256SUMS.txt` digests, rejects archive path-traversal entries and symlinks, smoke-tests `--help`, and keeps a rollback backup during replacement.
