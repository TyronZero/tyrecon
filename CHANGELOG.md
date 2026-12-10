# Changelog

## Unreleased

- Scan notices (informative, status unchanged): an apex with NXDOMAIN but assets from passive sources says "El dominio X ya no tiene registros DNS; los N activos proceden de fuentes históricas y pueden no existir hoy."; when 30% or more of at least 20 DNS queries needed a retry but the scan completed, "DNS inestable: N de M consultas necesitaron reintentos…" (never together with the dead-DNS warning). The wildcard control's real queries (up to 3) now count in the failed/total tally, and the "DNS inestable" notice is a single line with the totals of all validation batches.
- Pages: any `\uXXXX` escape that is printable ASCII is decoded (one pass); other escapes act as separators, so `\u2215api.example.com` no longer yields the host `u2215api.example.com`.
- Tests: the console summary and the TUI show the new notices as the first limitation; the TLS cancel-after-handshake probe test is now ordered deterministically.
- Scan status, mistyped domain: a root domain whose apex answers NXDOMAIN (checked by response code with direct A queries, only when MX, NS and TXT came back empty: the machine's resolver first, then two public ones; NXDOMAIN needs the system resolver to agree or be silent and the public ones to agree with each other, so a name that resolves under a VPN or split-horizon DNS is never reported; NODATA, a timeout or SERVFAIL never count) and no assets from any source ends `parcial`, and the first limitation says "El dominio X no tiene registros DNS ni activos conocidos: compruebe que está bien escrito."; before it ended `completo con avisos` with 0 assets and no clear notice. A domain with only an A record gets no warning; a dead DNS gets the DNS warning instead.
- Scan status, DNS down in guesses and expansion: a common-name guess (or the recursion/SAN/PTR expansion) whose resolver mostly failed now degrades the whole scan to `parcial` with the DNS limitation first (before: `completo con avisos`, or the degraded state of the expansion was lost); `interrumpido` still prevails.
- Scan status: when half or more of at least 20 DNS queries (assets, common-name guess, wildcard control) time out or fail (never NXDOMAIN), the scan is `parcial` and the first limitation says "El DNS no respondió: N de M consultas…"; before, a dead resolver or VPN still ended as `completo con avisos` with every asset unchecked.
- Ports, catch-all: three canary connections (port 1 and two distinct random high ports; at least 2 of 3 must connect, so one real service on a random port does not degrade the address) flag an address that accepts everything (`catch_all`); its ports are kept but not trusted, and one "media" finding per such address replaces the noise. Risky ports without a probe confirmation on a catch-all address stay visible as "baja" by design. An address with 16 or more open scanned ports but closed canaries is not catch-all: severities stay as they are and one informative "media" finding asks for banner verification. Canaries (3 connects per address) run only for addresses inside the port task budget.
- Ports, verification probes: read-only probes (no credentials, fixed bytes only) confirm FTP, Telnet, MySQL, VNC, Redis, Memcached, Docker API, Elasticsearch, PostgreSQL and RDP; confirmed risky ports stay "alta" with the banner as evidence, unconfirmed ones on catch-all addresses drop to "baja". Reports and console mark confirmed ports. Every probe has one absolute deadline (a service dripping bytes cannot stretch it) and stops with the scan. FTP needs FTP wording in the 220 greeting (SMTP is refused). Validated against real captured answers (`fixtures/probes/`) and fuzzed.
- Ports, Elasticsearch 8.x with default security (HTTPS only): when the plain probe does not confirm, one extra `GET /` over TLS is tried. The certificate is not verified (service reconnaissance only, no data sent); it confirms HTTP 401 only with an Elasticsearch marker (`X-Elastic-Product` header or `security_exception` in the body; realm "security" alone is not enough, also for the plain probe), or HTTP 200 with `X-Elastic-Product`/`cluster_name`.
- Findings: panel signatures are now a table (adds n8n, MinIO Console as "media"; Kong and MinIO by Server header as "baja"). A banner signature (Server header) no longer hides the "Página por defecto" finding of the same page.
- Pages: hosts hidden behind percent encoding (`%2Fadmin.example.com`, also double encoded) are no longer lost or mangled nor behind JSON `\u002f`-style escapes.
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
- Windows: the console is switched to UTF-8 with virtual terminal mode on start; cross-builds for amd64 and arm64 verified (not yet run on real Windows).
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

## 0.1.0 - development

- Added full-screen terminal-style console interface (`recon`) with no modes, asking only for an IP, URL or domain, a live event log, an HTTP status/IP results table with filters and detail, and per-run analyst name.
- Added permutations of discovered names and alternate web ports (8080, 8443, 8000, 8888) probed by name.
- Added bounded concurrent engine (worker pool, rate limits, stage budgets, progress events), web fingerprint, certificate-name discovery, wildcard disambiguation by web, MX/NS/SPF names, embedded wordlist, CertSpotter, HackerTarget and paginated urlscan.
- Hardened wildcard detection, refused non-public web targets, deduplicated evidence, stopped leaking the local inventory path, fixed PDF encoding.
- Added Go CLI, scope validation, IDN normalization, passive crt.sh discovery, inventory import and basic authorized DNS validation.
- Added SQLite history, comparison, evidence files and PDF, offline HTML, Markdown, JSON, CSV and TXT reports.
- Added local Linux AMD64 package with checksums and SBOM; prepared six-target archive builder and native CI matrix.
- Proposed GNU AGPL-3.0 for original code; added creator attribution and public documentation.
- No public release or platform-support declaration yet.
