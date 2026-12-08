# Changelog

## Unreleased

- Security: HTTPS verifies certificates by default. If verification fails, a bounded diagnostic request keeps the fingerprint but marks certificate and content as unverified; content-derived findings are informational and discovered names retain their provenance. Release packages will use v0.1.1 after merge and tagged CI verification.
- CI: CodeQL (security-extended) and dependency review, both pinned by commit and active once the repository is public; `govulncheck` and a single `ci-ok` gate on every pull request.
- Report folders always carry the time: `<first-name>-<date>-<HHMM>-<domain>`. A report is now four files (`report.pdf`, `report.html`, `inventory.csv`, `results.json`); the Markdown copy, `subdomains.txt`, `scan.log`, per-name evidence files, manifest and checksums were dropped as duplicates.
- Scan status `completo con avisos` when some public sources fail but others work; `parcial` is kept for all sources failing or names left unchecked.
- DNS names that time out are retried in slower rounds before being marked unchecked, so a burst of lookups no longer leaves a scan "parcial". Names that only answer because of a wildcard are no longer listed as working assets and get no port findings; the totals show them apart.
- Web fingerprint works on invalid certificates (records why), reads 512 KiB, extracts in-scope names from bodies, headers and same-host scripts, and lists missing security headers and technology hints. Every host and port is its own parallel task.
- Discovery: recursion under confirmed names, repeated rounds over names found in certificates and pages, AXFR against the domain's own name servers, Wayback Machine, reverse DNS of found addresses and their /24 neighbors (DNS only).
- Optional key based sources through environment variables: `TYRECON_VIRUSTOTAL_KEY`, `TYRECON_SECURITYTRAILS_KEY`, `TYRECON_CHAOS_KEY`, `TYRECON_SHODAN_KEY`.
- Intelligence: CDN and platform detection (Cloudflare ranges, CNAME and PTR hints), dangling CNAME and takeover leads, certificate expiry, exposed panels and default pages, SPF and DMARC, TCP connect scan of common ports only on addresses that are not CDN or cloud.
- Reports: prioritized findings (leads, not confirmed vulnerabilities), IP table, provider column, and changes since the previous scan of the domain.
- `--rango CIDR` (or `own_ranges` in the configuration): blocks you declare as the target's own (IPv4, public, up to /20, 16384 addresses in total) are swept by reverse DNS, probed for live hosts, port scanned and fingerprinted by IP; certificate names found there feed the scan.
- Risk ranking: old-software banners (a lead, banners can be spoofed), a risk score per asset and a "least secure assets" section in every report.
- `--jsonl` prints one JSON object per asset on stdout (progress goes to stderr). The console gains `/` search over names, IPs, titles and providers.
- DNS: when the system resolver fails or times out (never on NXDOMAIN), the name is retried against the machine's other resolvers and then public ones (1.1.1.1, 9.9.9.9, 8.8.8.8); only that name is sent to them.
- The product is now called **tyrecon** (binary, module, `TYRECON_*` variables, `.tyrecon/`); `recon` and `tyzero-recon` are no longer installed. TyZero stays as the author.
- Windows: the console is switched to UTF-8 with virtual terminal mode on start; the AMD64 archive passed native CI installation and runtime checks, while ARM64 remains cross-compiled only.
- `tyrecon update PACKAGE --sha256 HASH`: manual, verified update with no server. Checks the hash you got through another channel, platform, version and that the new binary runs; keeps `tyrecon.old`; `--dry-run`, `--rollback` and `--force`.
- Console target field redesigned as a viewfinder: corner marks that turn cyan when the target is valid and red when it is not, and a live line that shows the domain that will be scanned (or why the input cannot be used) while typing.
- Console motion: glint across the wordmark, live radar while scanning (one dot per name, lit by the sweep), log lines that decode from noise, a glint on the active progress bar and a short cascade when results appear. Nothing animates on typing or navigation; `TYRECON_NO_MOTION=1` disables it.
- Console: boot animation, shell-style prompt, rhythm bar and stage column while scanning, and result tabs (assets, findings, IPs and ports).
- PDF reports use real tables (wrapped cells, repeated header, striped rows) for live assets, inventory, IPs, risk, findings, coverage, web services and parameters. `examples/` holds a demo built from invented data (`go run ./scripts/demo DIR`).
- Report folders are `<first-name>-<date>-<domain>`; reports show the analyst once in a fact sheet, one credit line at the end, and a cleaner HTML layout. The console start screen shows the TYRECON wordmark.
- Console: new stages, findings counters, issues in the detail view.
- Scan without confirmation; `--authorized` is deprecated; `authorized_domains` stays as an optional allow-list. Author shown as "TyZero". `DISCLAIMER.md` added. Download package tidied (`info/`).

## Unreleased (local)

- No authorization confirmation: the console scans right away; `--authorized` is deprecated. `authorized_domains` stays as an optional allow-list. Use only on systems you own or have permission to test.
- Sources run in parallel; higher DNS/web rates; shorter timeouts on alternate web ports.
- Reports show totals and a table of working assets (HTTP responders); CSV gains http, title and alternate ports.
- Author shown as "TyZero". Download package tidied: `info/` holds notices, SBOM and checksums.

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
