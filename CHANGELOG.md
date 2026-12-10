# Changelog

## Unreleased

## 0.1.1 - preview (2026-12-10)

### Added
- English and Spanish across the console, the command line and the reports (HTML, PDF, Markdown, CSV). It follows `LANG`; choose it with `--lang`, `language:` in the configuration, `TYRECON_LANG` or `ctrl+l` in the console. Stored data keeps its Spanish identifiers, and a saved scan can be regenerated in either language.
- The HTML report is responsive: tables become stacked cards on phones, nothing overflows the viewport and long names wrap.
- `--dns` (or `dns:` in the configuration) replaces the system resolvers for the whole scan, which helps behind a VPN, NAT or virtual machine.
- DNS pacing adapts to timeouts, and names the system resolver could not answer are retried against public resolvers.
- Scans survive a lost connection: tyrecon checks connectivity before and during a scan, waits for it to return (`--espera-red`), saves a checkpoint after each clean phase and continues with `--reanudar`. Works on Linux, macOS and Windows.
- Public sources are retried on overload and rate-limit answers (429, 498, 502, 503, 504). The last good answer of each source is kept per domain and used, marked as cached in the report, when the source is down. RapidDNS was added as a backup source.
- Passive banner checks for SSH, SMTP, POP3 and IMAP, and banner verification for risky ports (FTP, Telnet, MySQL, PostgreSQL, Redis, Memcached, Docker API, Elasticsearch, VNC, RDP).
- Catch-all (wildcard) hosts are detected and labelled instead of being listed as live names.
- `--sin-puertos` scans without opening TCP connections to resolved addresses, and the report states it in the scan type.
- A technical summary groups repeated timeouts and CDN error codes instead of listing them per asset.

### Changed
- Reports (HTML, PDF, Markdown, CSV) are built from one shared model with no repeated sections: summary, exposed surface, findings, exceptions, changes, coverage and limitations, parameters and technical appendix. Assets that share the same addresses appear once.
- The scan reports unreliable DNS and nonexistent domains explicitly instead of ending as a clean scan.
- The wildcard control retries slow answers before giving up, so one slow lookup no longer leaves every name unchecked.
- The console wraps long notices to the terminal width and hides table columns by priority on narrow terminals.
- Before a standard scan the console asks whether you are authorized to scan the domain: `s` runs the full scan, `p` runs it without TCP connections to the resolved addresses, `esc` goes back. `tyrecon scan` asks the same on a terminal; it does not ask with `--sin-puertos`, when resuming, or when the domain is listed in `authorized_domains`. Without a terminal nothing is asked. `--authorized` stays deprecated.

### Security
- HTTPS verifies certificates by default. When verification fails, a bounded diagnostic request keeps the fingerprint but marks the certificate and content as unverified; findings derived from that content are informational and discovered names keep their provenance.
- `update` verifies the package's build provenance with `gh attestation verify` before it reads or runs anything from it; a checksums file shipped beside the package only checks integrity.
- The history database is refused if it is a symbolic link and is created with private permissions.
- CSV output neutralizes cells that start with formula characters; Markdown output escapes text coming from scanned hosts.

## 0.1.0 - preview (2026-12-08)

- Added full-screen terminal-style console interface (`recon`) with no modes, asking only for an IP, URL or domain, a live event log, an HTTP status/IP results table with filters and detail, and per-run analyst name.
- Added permutations of discovered names and alternate web ports (8080, 8443, 8000, 8888) probed by name.
- Added bounded concurrent engine (worker pool, rate limits, stage budgets, progress events), web fingerprint, certificate-name discovery, wildcard disambiguation by web, MX/NS/SPF names, embedded wordlist, CertSpotter, HackerTarget and paginated urlscan.
- Hardened wildcard detection, refused non-public web targets, deduplicated evidence, stopped leaking the local inventory path, fixed PDF encoding.
- Added Go CLI, scope validation, IDN normalization, passive crt.sh discovery, inventory import and basic authorized DNS validation.
- Added SQLite history, comparison, evidence files and PDF, offline HTML, Markdown, JSON, CSV and TXT reports.
- Published a GitHub pre-release with six Linux, macOS and Windows archives, SHA-256 checksums, CycloneDX SBOMs and build provenance attestations. Linux, macOS and Windows native CI jobs passed; ARM64 runtime checks remain pending.
- Proposed GNU AGPL-3.0 for original code; added creator attribution and public documentation.
- This preview does not declare official ARM64 support; macOS Developer ID signing and notarization and Windows code signing remain pending.
