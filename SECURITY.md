# Security Policy

## Reporting a Vulnerability

Because RustyTrace interacts with OS kernel firewall backends (Windows Filtering Platform, Linux `nftables`, macOS `pfctl`) and can run with elevated privileges, please report security issues privately rather than opening a public issue.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/DaWasteh/RustyTrace/security/advisories/new) if enabled on the repository.
2. Include steps to reproduce, target OS/architecture, RustyTrace version (`Cargo.toml` / binary file version), and potential impact.

Reports will be reviewed on a best-effort basis and fixed before public disclosure whenever possible.

## Scope & Safety Notes

- Kernel firewall rule changes require Administrator (`Windows`) or `root` (`Linux`/`macOS`) privileges.
- Always run `--cleanup-firewall` if you want to purge all RustyTrace-managed kernel filters.
- Release binaries include `SHA256SUMS.txt` so downloads can be verified before execution.
