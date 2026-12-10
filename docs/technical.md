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
tyrecon update PACKAGE --sha256 HASH
tyrecon version | doctor | config show
```

Useful `scan` flags: `--analyst NAME`, `--company NAME`, `--rango CIDR` (repeatable), `--jsonl` (one JSON object per asset on stdout, progress on stderr), `--otx`, `--no-crtsh`, `--config FILE`.

## Where files go

Everything is relative to the folder you run the program from, unless a configuration file says otherwise:

| What | Default |
|---|---|
| Reports | `reports/<first-name>-<date>-<HHMM>-<domain>/` (two scans in the same minute get a random suffix) |
| Scan history | `.tyrecon/history.db` (SQLite) |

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

## Your own address blocks

`--rango 203.0.113.0/24` (or `own_ranges`) declares blocks that belong to the target. They are swept by reverse DNS, probed for live hosts and port scanned. Limits: IPv4 only, public addresses only, at most /20 per block and 16,384 addresses in total.

## Status of a scan

`completo`: every step finished. `completo con avisos`: at least one public source returned an error but others worked. `parcial`: every source failed, or some names could not be checked by DNS in time (after retries), or the root domain's apex answers NXDOMAIN (response code of direct A queries, asked only when MX/NS/TXT are empty: system resolver first, then two public ones that must agree; any NOERROR or conflict means no warning; NODATA, timeout and SERVFAIL never count) and no source found any asset (first limitation: check the spelling; a dead DNS gets the DNS warning instead), or half or more of at least 20 DNS queries timed out or failed (unreliable resolver; NXDOMAIN does not count). `interrumpido`: cancelled; what was found is kept. Two informative limitations never change the status: an NXDOMAIN apex with passive assets ("ya no tiene registros DNS; los N activos proceden de fuentes históricas") and an unstable resolver (30% or more of at least 20 queries, wildcard control queries included, needed a retry; one notice with the totals of all batches, but the scan completed). The report's **coverage** table lists every source with its status and error.

## Asset states

`confirmado` (resolved during this scan), `candidato` (a source named it; not proof), `sin_resolucion`, `wildcard`, `wildcard_distinto` (the domain answers every name but this one answers differently), `no_comprobado`.

## Console keys

Start: `Enter` launch, `Esc` quit. Results: `Tab` or `1` `2` `3` switch view (assets, findings, IPs and ports), `↑↓` move, `Enter` detail, `/` search, `f` filter by HTTP class, `s` sort, `u` show names that do not resolve, `n` new scan, `q` quit. `Esc` or `Ctrl+C` during a scan cancels and keeps the partial result.

## Updating

There is no update server. `tyrecon update PACKAGE --sha256 HASH` checks the hash you obtained through another channel, that the package matches this system and is newer, that the binary inside matches its declared checksum and that it runs; then it swaps the binary, keeping the old one as `tyrecon.old`. `--dry-run` verifies only, `--rollback` swaps back (twice undoes it), `--force` allows the same or an older version. A `checksums.sha256` next to the package (`--checksums`) only protects against a damaged download.

## Windows

The package contains `tyrecon.exe`, `install.ps1` and `info\install-local.ps1`. The program switches the console to UTF-8 with virtual terminal mode on start. See [verification](verification.md) for what was and was not tested on Windows.

## Safety measures in the code

Requests refuse non-public addresses at connection time; certificates are judged manually (the fingerprint works on bad certificates, trust is reported separately); control characters in remote text are removed; response sizes and request rates are capped; third-party responses never become file paths.

## Verification and packaging

`go vet ./...`, `go test -race ./...` and the Python checks in `tests/`. `python3 scripts/package.py` builds the archives for all six targets with checksums, a CycloneDX SBOM and build information. `go run ./scripts/demo DIR` writes the demo report in `examples/` from invented data.
