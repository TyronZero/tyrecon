# Architecture and portability

The canonical `recon.Result` is consumed by the SQLite store and all report renderers. `recon.Provider` isolates each discovery source. The core normalizes names and correlates provenance without treating historical certificate data as live DNS evidence. Reports use an offline Go PDF library and an embedded HTML template; the runtime does not require Bash, Python, a browser, CGO or Docker.

Go `filepath`, `os` and `context` APIs manage paths, files and cancellation. SQLite uses the pure-Go `modernc.org/sqlite` driver. Unix permission modes provide additional protection on compatible systems; Windows ACL behavior must be validated separately. Files created under a user-selected report directory may contain sensitive information.

## Threats and current controls

- Invalid names and scope confusion: IDN normalization and DNS label/suffix validation.
- Untrusted source content: HTML escaping and rejection of out-of-scope assets.
- Local disclosure: owner-only file and directory modes where supported.
- Resource exhaustion: a total scan timeout with per-source and per-stage budgets, hard caps of 64 workers and 200 requests per second, 8 MiB limits for source responses, a bounded embedded wordlist in the standard profile, 64 KiB web bodies, refusal of non-public IP addresses at connection time, and ten-second timeouts for HTTP/TLS checks.
- Redirect abuse: historical-source redirects are restricted to HTTPS on the same host; HTTP/TLS checks do not follow redirects.

## Open risks

- HTTP/TLS checks are limited to HEAD requests on DNS-confirmed names or historical names with wildcard DNS answers; wildcard status remains uncertain. ASN, CDN and provider intelligence remain unimplemented.
- DNS and wildcard validation are basic; repeated answers and rebinding are not modeled.
- SQLite and report file protections require native Windows testing.
- PDF pagination and report sections need larger fixtures and visual checks.
- Regenerating a scan creates a new report directory and preserves earlier artifacts.
