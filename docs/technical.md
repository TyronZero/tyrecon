# Technical reference

Details that the [README](../README.md) leaves out on purpose.

## Commands

```sh
tyrecon                         # console interface (needs a terminal)
tyrecon scan example.com        # full scan, no interface; writes the reports
tyrecon scan example.com --profile inventory --inventory fixtures/inventory-example.txt
tyrecon history example.com     # earlier scans of a domain
tyrecon report SCAN_ID          # rebuild the reports of a stored scan, offline
tyrecon compare FIRST_ID SECOND_ID
tyrecon update PACKAGE           # verifies release provenance with gh
tyrecon version | doctor | config show
```

The console and `tyrecon scan` (on a terminal) ask for authorization before a standard scan that will connect to ports; `authorized_domains` entries, `--sin-puertos` and `--reanudar` skip the question, and without a terminal it is never asked. Useful `scan` flags (`--lang es|en` works on every command): `--sin-puertos` (no TCP connections to resolved addresses: DNS, web and public sources only; use it when you do not own the infrastructure the names point to), `--analyst NAME`, `--company NAME`, `--rango CIDR` (repeatable), `--jsonl` (one JSON object per asset on stdout, progress on stderr), `--otx`, `--no-crtsh`, `--config FILE`, `--reanudar[=ID]`, `--espera-red DURATION` (default 60s, `0` = do not wait), `--sin-checkpoint`.

## Where files go

Everything is relative to the folder you run the program from, unless a configuration file says otherwise:

| What | Default |
|---|---|
| Reports | `reports/<first-name>-<date>-<HHMM>-<domain>/` (two scans in the same minute get a random suffix) |
| Scan history | `.tyrecon/history.db` (SQLite) |
| Checkpoints | `checkpoints/<scan-id>.json` in the same folder as the history database (0600, deleted when the scan completes) |

Each report folder holds four files: `report.pdf`, `report.html` (works offline), `inventory.csv` and `results.json` (every asset with its evidence, enough to rebuild anything else).

## Configuration file

`--config file.yml`. Unknown keys are rejected.

| Key | Meaning |
|---|---|
| `reports_dir`, `database` | Where reports and history go |
| `analyst`, `owner`, `company` | Names printed in the report |
| `classification` | Label printed in the report (default `Sin clasificar`) |
| `authorized_domains` | Optional allow-list: other domains are refused |
| `own_ranges` | IPv4 blocks you declare as the target's own (see below) |
| `dns` | Resolvers (IP or IP:port) that replace `/etc/resolv.conf` for the whole scan; same as `--dns` (the flag wins) |

## Environment variables

| Variable | Effect |
|---|---|
| `TYRECON_VIRUSTOTAL_KEY`, `TYRECON_SECURITYTRAILS_KEY`, `TYRECON_CHAOS_KEY`, `TYRECON_SHODAN_KEY` | Enable that source; keys are sent as headers, never in URLs |
| `TYRECON_NO_MOTION=1` (or `NO_MOTION`) | Turn off the console animations |

## What a scan does

1. **Public sources**, in parallel: urlscan.io (up to five pages of history), crt.sh, CertSpotter, HackerTarget, Wayback Machine, the keyed sources above, and AlienVault OTX with `--otx`. A source that fails is recorded as a limitation and never stops the scan. These services learn the domain you query.
2. **The domain's own DNS**: MX, NS and SPF names, zone-transfer attempts (AXFR) against its own name servers, and an embedded wordlist of about two thousand labels resolved at a bounded rate, with a random-name wildcard control.
3. **Validation**: every name is resolved; when the system resolver fails (never on NXDOMAIN) only that name is retried against other resolvers, including public ones.
4. **Web and TLS** (bounded GET, 512 KiB, no proxy, no redirects, non-public IPs refused at connection time): status, title, server, technology hints, missing security headers, certificate issuer, expiry and names. Names found in certificates, pages, headers and same-host scripts are added and validated, over up to three rounds; confirmed names are also probed for nested subdomains.
5. **IP intelligence**: reverse DNS of every address, CDN and cloud detection (embedded Cloudflare ranges plus CNAME and PTR hints), reverse-DNS sweep of the neighbouring /24 (DNS only, never a port probe), and a TCP connect scan of common ports **only** on addresses that are not shared CDN or cloud addresses.
6. **Findings**: dangling CNAMEs and takeover leads, expired certificates, exposed admin panels and default pages, old-software banners, directory listings, SPF and DMARC weaknesses. Each asset gets a risk score (high 10, medium 4, low 1) used only to rank leads; it is not CVSS.

Findings are leads to verify, not confirmed vulnerabilities. No scan guarantees complete coverage.

## Connection loss, checkpoints and resume

**Profiles.** `passive` and `standard` need the Internet. `inventory` only reads your file (no network). `offline` is not a scan: `scan --profile offline` is refused with "use report para regenerar sin comunicaciones"; rebuilding reports from a stored scan is `tyrecon report ID`, which never touches the network.

**Detector** (`internal/recon/netwatch.go`, enabled by `Plan.NetWatch`, always on in the CLI and TUI, off for library callers). A TCP connect to public IP literals (`1.1.1.1:443`, `9.9.9.9:443`, `8.8.8.8:53`; no DNS, independent of the target) runs once at the start of `passive` and `standard` scans. During the port, canary, declared-range and web phases each operation reports to a window of the last 50; a probe is due when 30% of them (at least 10 samples) hit a timeout or an unreachable error, or 5 did and 15 seconds passed without a probe; never twice within 10 seconds (known limit: comments). A refused connection is an answer, not a loss. A loss is confirmed only if two probe rounds 1 second apart fail; if any probe works the target is filtering and nothing is marked. A phase that saw any network failure since the last good probe gets one closing probe before it is taken as good (at most one extra per phase, none without failures). If the start probe fails but the target's own DNS answers (or `--dns` is set), the scan runs normally with the detector off and an informative limitation; "Sin conexión a Internet al iniciar" needs the probes and the DNS to fail together.

**Alternative baseline.** If the fixed destinations fail but the target's DNS answered (network evidence), the start also tries the effective DNS resolvers (`--dns`, else `resolv.conf`; only public addresses: loopback stubs, routers, WSL2 `10.x`, Tailscale `100.100.100.100` and link-local keep answering without Internet and are excluded) on their TCP port (a refusal counts as an answer: the resolver is there). The resolvers that answered become the only destinations of every later confirmation probe, and the detector is on with the informative limitation "Los destinos públicos de prueba están bloqueados…". Up to 2 public addresses already resolved for the target (443 and 80) are dialled only if no resolver answered, and only as a sign of life: the target cannot tell a lost connection from itself filtering us, so they never activate the detector (limitation "…los resolvedores DNS no respondieron por TCP (el objetivo sí)…"). If nothing answers, nothing changes from before (detector off, informative limitation). With a healthy fixed probe none of this runs (same single start probe). known limit: a network whose only resolvers are private gets no alternative baseline (detector off, informative limitation; `--dns` with a public resolver enables it), and a resolver that did not answer at the start is never used as a baseline.

**Recovery.** On a confirmed loss workers stop starting operations (ctx still wins), the prober waits with 1s..8s backoff up to `--espera-red` (`Plan.NetWait`, default 60s; waiting counts against the phase and total budgets), and when the connection returns only the operations that failed during the outage are retried; successful ones are never repeated. If it does not return, those operations stay unchecked. Unchecked is not negative: ports stay out of `open_ports` and the address gets `ports_incomplete`; web checks read "no comprobado: se perdió la conexión"; a canary without signal does not decide catch-all; declared-range probes are not read as powered-off hosts. The scan is `parcial` (`interrumpido` prevails) and the first limitation names the phase and the counts. The banner verification (read-only probes of the open risky ports) and the by-IP web fingerprint of declared ranges are watched too: a dial that fails for lack of connection is retried after recovery (only that one); if it never recovers the ports get `banner_unchecked` (shown as "(banner sin comprobar)"; `ports_incomplete` is only for ports not scanned), the fingerprint reads "no comprobado: se perdió la conexión", findings report "abierto sin comprobar el servicio" (`baja`) instead of the high "puerto abierto a Internet" alert, and the limitations "…verificación de banners…" / "…huella web de los rangos declarados…" are added. A connection that opens and then reports the route gone mid-banner (unreachable/down, `WSAE*` on Windows) counts like a failed dial; a read timeout is indistinguishable from a silent service and does not. A canary check lost to a confirmed outage sets `catch_all_unknown`: its open risky ports without banner are `baja` "sin confirmar", not the high alert. On Windows the Winsock codes (10061, 10051, 10065, 10050, 10060) are matched explicitly (`netcodes_windows.go`) because `syscall.ECONNREFUSED` and friends are invented values there. A filtered port of the target counts as a network failure, so each watched phase may spend one closing probe (at most about six per scan, tested); the result is unchanged. Not covered: sources and DNS phases (they keep the DNS rules above).

**Checkpoints.** After each clean phase (`fuentes`, `dns`, `web`, `expansion`, `ip`, `cierre`: not interrupted, not `parcial`, nothing unchecked for lack of connection) `checkpoints/<id>.json` is replaced atomically: temp file in the same directory, fsync, rename, 0600. The file is `{schema, sha256, payload}`; the payload has domain, profile, engine version, completed phases, the partial `Result`, the effective `--dns` and ranges, and the DNS retry tally. After the first unclean phase no later checkpoint is written, so the last one is always a state a resume can trust. A kill -9 leaves the previous valid file. Checkpoints are untrusted input: the directory must be a real directory of the user with mode 0700 (on Windows: a real directory whose owner is the current user's SID, or Administrators when the process is a member (`CheckTokenMembership` with the NULL token, which Windows turns into an impersonation token; an error rejects), checked with `golang.org/x/sys/windows`; known limit: the DACL and the owner of individual files are not inspected, the default one under `%LOCALAPPDATA%` already excludes other users; not exercised by tests, only cross-compiled), files are opened without following symlinks and must be regular, own, at most 32 MiB and named `<scan id>.json`; on load the domain, profile, assets (in scope, valid IPs), phase names, status and restored ranges (same rules as `--rango`) are validated even though the checksum matches. Ctrl+C/SIGTERM or a lost connection still stores the partial result as `interrumpido`/`parcial` in the history and writes the reports; the checkpoint stays. It is deleted when the scan ends `completo` or `completo con avisos`. `--sin-checkpoint` writes none.

**Resume.** `scan DOMAIN --reanudar` picks the newest valid checkpoint of that domain and profile; `--reanudar=ID` (or `--reanudar ID`) a specific one. Domain, profile, schema, engine version and checksum must match, otherwise the error says why and suggests a new scan. Completed phases are skipped and their validated assets reused; the rest runs normally. The result has a new ID and start time, `effective_config.resumed_from`, and equals an uninterrupted scan otherwise (tested). Older than 24 hours: an informative limitation, and a yes/no prompt only when stdin is a terminal (never blocks otherwise). Sources recorded as `fallida` in the checkpoint are queried once more on resume (only those; completed ones are not): if one answers, its assets are merged, its coverage becomes `completada`, its warning is removed (and `completo con avisos` becomes `completo` if that was the only warning); if it fails again the original error stays. New names it brings go through the already-skipped DNS, web and IP phases (only them, same budgets and gate; the IP step also repeats the reverse-DNS sweep of their /24 blocks, known limit: no per-block memory); any still unvalidated becomes `no_comprobado` with a limitation and the status is at best `parcial`.

## DNS in VPN, NAT and VM environments

**Wildcard control.** `wildcardControl` asks three random names; one that times out or fails is asked again up to three times (timeouts 1x, 1.6x, 2.4x the base: 5s, 8s, 12s) before the control is declared failed, so a resolver that is merely slow on uncached names does not leave every asset `no_comprobado`. A clean NXDOMAIN is never retried. Without `--dns`, if the system control still fails, the rescue (public resolvers) is eligible even when the dead-DNS ratio is not met: it establishes its own control and re-asks the unclassified names; only positive answers fill them. With `--dns`, or if the public control fails too, they stay `no_comprobado` with "No se pudo establecer control wildcard". known limit: worst case for a dead resolver is about 25s per control (5+8+12) instead of 5s.

`--dns 1.1.1.1,8.8.8.8` (or `dns:`) makes every DNS query of the scan use only those resolvers (IPv4/IPv6, optional port). Without it the system resolvers are used and, only when they fail in bulk (the dead-DNS rule: half or more of at least 20 queries), the failed names get one retry against 1.1.1.1 and 9.9.9.9; that retry may only fill names left `no_comprobado` with a positive answer, and is noted as an informative limitation. Independently, the DNS pace is adaptive (AIMD): when 30% or more of the last 50 queries time out the rate and concurrency halve (never below 10%) and climb back 10% per 10 clean answers; with no timeouts it never intervenes. Thresholds are heuristics (known limit: comments in `internal/recon/pool.go`).

## Report layout

HTML, PDF and Markdown draw one shared view (`internal/report/view.go`), so a fact appears once and in the same order: executive summary, exposed surface, findings, web and certificate exceptions, changes, coverage and limitations, parameters, technical appendix.

- Exposed surface: assets that resolve to the same set of IPs form one block (provider, IPs once, assets grouped by identical status, HTTP code and title). Alternate ports shared by two or more assets of a block are written once; each asset shows only its exceptions. Assets with their own IP go to one table with the IP column. Names inside blocks are relative to the scanned domain.
- Findings: same severity and title in several places is one finding with the list of affected places and a count. Findings that differ only by an IP in the title (open ports without banner, catch-all addresses) are merged by IP. When the detail differs between places it is shown next to each place.
- Web exceptions: untrusted, expired or soon-to-expire (30 days) certificates and 5xx answers from the origin. Wildcard assets only repeat the control answer and are left out. Every check stays in `results.json`, `inventory.csv` and the folded HTML detail.
- Findings keep every distinct detail: the same title twice on one asset lists both details. Open ports without banner are split by cause: catch-all confirmed, or undecided because the connection was lost (never reported as a confirmed catch-all).
- The PDF cuts a name list in one cell at 60 names and any cell that would not fit a page, always pointing to `results.json`; HTML and Markdown list everything. The coverage table shows the error of a failed source in all three formats (the matching "Fuente X: error" limitation is not repeated).
- `inventory.csv` neutralizes spreadsheet formulas: a text cell starting with `=`, `+`, `-`, `@`, tab or CR gets a leading apostrophe; plain numbers are untouched. `results.json` keeps the original text. PDF text outside Windows-1252 (emoji, CJK) is replaced by `?`.
- IP addresses are written in canonical compressed form. The PDF tables wrap on spaces and shrink the font of a cell whose longest word does not fit, so an address is never split.
- Fixed texts use Spanish with accents (the PDF converts text to Windows-1252). `internal/report/language_test.go` checks the rendered Spanish reports against a list of forbidden phrases and for the accented titles.

**Languages.** Spanish is the canonical language of everything stored: statuses, limitations, finding titles and source names stay in Spanish in `results.json`, checkpoints and the history, so no logic and no saved scan depends on the display language. `internal/i18n` translates when text is shown: `T(text)` looks the Spanish text up in the catalog (`catalog_*.go`) and, for texts that carry numbers or names, matches the catalog's format string (`El dominio %s ya no tiene registros DNS`) and fills the captured parts into the English one, translating a captured part that is itself a known sentence. A text the catalog does not know is returned unchanged. The language is chosen once at start (`--lang`, then `language:` in the configuration, then `TYRECON_LANG`, `LC_ALL`, `LC_MESSAGES` and `LANG`, then Spanish) and can be switched in the console with `ctrl+l`. Code that compares or parses messages always uses the Spanish text and translates only where it shows it. To add or change a text, edit the catalog; `TestCatalogIsConsistent` checks that the verbs of both sides match and `TestEnglishReportHasNoSpanishText` renders a fixture in English and fails on any Spanish left. Another language is one more map in the catalog and one more case in `Parse`.

## Technical summary in reports

Per-asset web checks that are only technical noise (timeouts, refused connections, resolution failures, Cloudflare 520-527) are removed from the body lists of the HTML, PDF and Markdown reports and grouped in a final "Resumen técnico" by kind and port with a count and the affected assets (PDF/Markdown cut each list at 40 names). `results.json` and `inventory.csv` keep every check, and the HTML carries the full list in a folded `<details>`.

## Passive banner probes

SSH (22), SMTP (25, 587), POP3 (110) and IMAP (143) are confirmed by reading the greeting only (no bytes sent) with exact prefixes: `SSH-2.<d>-`/`SSH-1.99-`, `220 ` naming SMTP/ESMTP, `+OK`, `* OK`. They are not risky ports: a confirmation marks the port "(confirmado)" and appears in the verified evidence, never as a finding. Implicit-TLS ports (465, 993, 995) have no probe.

## Your own address blocks

`--rango 203.0.113.0/24` (or `own_ranges`) declares blocks that belong to the target. They are swept by reverse DNS, probed for live hosts and port scanned. Limits: IPv4 only, public addresses only, at most /20 per block and 16,384 addresses in total.

## Status of a scan

`completo`: every step finished. `completo con avisos`: at least one public source returned an error but others worked. `parcial`: every source failed, or some names could not be checked by DNS in time (after retries), or the root domain's apex answers NXDOMAIN (response code of direct A queries, asked only when MX/NS/TXT are empty: system resolver first, then two public ones that must agree; any NOERROR or conflict means no warning; NODATA, timeout and SERVFAIL never count) and no source found any asset (first limitation: check the spelling; a dead DNS gets the DNS warning instead), or half or more of at least 20 DNS queries timed out or failed (unreliable resolver; NXDOMAIN does not count). `interrumpido`: cancelled; what was found is kept. Two informative limitations never change the status: an NXDOMAIN apex with passive assets ("ya no tiene registros DNS; los N activos proceden de fuentes históricas") and an unstable resolver (30% or more of at least 20 queries, wildcard control queries included, needed a retry; one notice with the totals of all batches, but the scan completed). The report's **coverage** table lists every source with its status and error.

## Asset states

`confirmado` (resolved during this scan), `candidato` (a source named it; not proof), `sin_resolucion`, `wildcard`, `wildcard_distinto` (the domain answers every name but this one answers differently), `no_comprobado`.

## Console keys

Start: `Enter` launch, `Esc` quit. Results: `Tab` or `1` `2` `3` switch view (assets, findings, IPs and ports), `↑↓` move, `Enter` detail, `/` search, `f` filter by HTTP class, `s` sort, `u` show names that do not resolve, `n` new scan, `q` quit. `Esc` or `Ctrl+C` during a scan cancels and keeps the partial result.

## Updating

There is no update server. By default, `tyrecon update PACKAGE` uses `gh attestation verify` to check the package against `tyzero-security/tyrecon`, `.github/workflows/release.yml`, and the version tag derived from the package name. The attestation must verify before the new binary is read or run. The command then checks platform, version and the binary checksum inside the package, runs the new binary once, and swaps it in while keeping `tyrecon.old`. `--dry-run` verifies only; `--rollback` swaps back; `--force` allows an older or equal version but does not bypass provenance verification. `--sha256 HASH` is an offline alternative only when the expected hash came through an independent trusted channel. `--checksums FILE` is an additional integrity check, never proof of origin by itself.

## Windows

The package contains `tyrecon.exe`, `install.ps1` and `info\install-local.ps1`. The program switches the console to UTF-8 with virtual terminal mode on start. See [verification](verification.md) for what was and was not tested on Windows.

## Safety measures in the code

Requests refuse non-public addresses at connection time; certificates are judged manually (the fingerprint works on bad certificates, trust is reported separately); control characters in remote text are removed; response sizes and request rates are capped; third-party responses never become file paths.

## Verification and packaging

`go vet ./...`, `go test -race ./...` and the Python checks in `tests/`. `python3 scripts/package.py` builds the archives for all six targets with checksums, a CycloneDX SBOM and build information. `go run ./scripts/demo DIR` writes the demo report in `examples/` from invented data.
