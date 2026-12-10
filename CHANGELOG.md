# Changelog

## Unreleased

### Added
- English and Spanish across the console, the command line and the reports (HTML, PDF, Markdown, CSV). It follows `LANG`; choose it with `--lang`, `language:` in the configuration, `TYRECON_LANG` or `ctrl+l` in the console. Stored data keeps its Spanish identifiers, and a saved scan can be regenerated in either language.
- The HTML report is responsive: tables become stacked cards on phones, nothing overflows the viewport and long names wrap.
- `--dns` (or `dns:` in the configuration) replaces the system resolvers for the whole scan, which helps behind a VPN, NAT or virtual machine.
- DNS pacing adapts to timeouts, and names the system resolver could not answer are retried against public resolvers.
- Scans survive a lost connection: tyrecon checks connectivity before and during a scan, waits for it to return (`--espera-red`), saves a checkpoint after each clean phase and continues with `--reanudar`. Works on Linux, macOS and Windows.
- Public sources are retried on overload and rate-limit answers (429, 498, 502, 503, 504). The last good answer of each source is kept per domain and used, marked as cached in the report, when the source is down. RapidDNS was added as a backup source.
- Passive banner checks for SSH, SMTP, POP3 and IMAP, and banner verification for risky ports (FTP, Telnet, MySQL, PostgreSQL, Redis, Memcached, Docker API, Elasticsearch, VNC, RDP).
- Catch-all (wildcard) hosts are detected and labelled instead of being listed as live names.
- `--sin-puertos` scans without opening TCP connections to resolved addresses.
- A technical summary groups repeated timeouts and CDN error codes instead of listing them per asset.

### Changed
- Reports (HTML, PDF, Markdown, CSV) are built from one shared model with no repeated sections: summary, exposed surface, findings, exceptions, changes, coverage and limitations, parameters and technical appendix. Assets that share the same addresses appear once.
- The scan reports unreliable DNS and nonexistent domains explicitly instead of ending as a clean scan.
- The wildcard control retries slow answers before giving up, so one slow lookup no longer leaves every name unchecked.
- The console wraps long notices to the terminal width and hides table columns by priority on narrow terminals.
- Before a standard scan the console asks whether you are authorized to scan the domain: `s` runs the full scan, `p` runs it without TCP connections to the resolved addresses, `esc` goes back. `tyrecon scan` asks the same on a terminal; it does not ask with `--sin-puertos`, when resuming, or when the domain is listed in `authorized_domains`. Without a terminal nothing is asked. `--authorized` stays deprecated.

### Security
- `update` no longer trusts a checksums file found next to the package. Use `--sha256` with a hash received through another channel, or name the file with `--checksums`.
- The history database is refused if it is a symbolic link and is created with private permissions.
- CSV output neutralizes cells that start with formula characters; Markdown output escapes text coming from scanned hosts.

## 0.1.0

First development version.

- Go command line tool with scope validation, IDN normalization, inventory import and authorized DNS, HTTP and TLS checks.
- Full-screen console interface with live progress, a filterable results table and a per-scan analyst name.
- Passive discovery from crt.sh, CertSpotter, HackerTarget and urlscan.io, plus name permutations, alternate web ports and certificate names.
- SQLite history with comparison between scans.
- Reports in PDF, HTML, Markdown, JSON, CSV and TXT, with evidence files.
- Linux package with checksums and SBOM, and an archive builder for six targets.
- Licensed under the GNU AGPL-3.0.
