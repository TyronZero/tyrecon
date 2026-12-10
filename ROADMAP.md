# Roadmap

What exists today, and what is planned. Nothing here is a release promise.

## Available

- Discovery from public sources, common names, certificates, DNS records and reverse lookups.
- DNS, HTTP and TLS validation with wildcard detection and public-resolver fallback.
- Port checks on the addresses of the scanned domain, with banner verification for FTP, Telnet, MySQL, PostgreSQL, Redis, Memcached, Docker API, Elasticsearch, VNC and RDP.
- Reports in PDF, HTML, Markdown, JSON, CSV and TXT; local history and comparison between scans.
- Checkpoints and resumable scans.

## Planned

- Banner probes for SMB, RPC, NetBIOS, Oracle, MSSQL and MongoDB. Today these ports stay "sin confirmar".
- English and Spanish across the tool, and a responsive HTML report.
- Signed packages for macOS and Windows, and distribution through package managers (Homebrew, Scoop, WinGet, AUR, `.deb`).
- More passive sources and infrastructure intelligence.

## Known gaps

- Windows and macOS builds are cross-compiled and tested in CI; they have had less real-world use than Linux.
- On Windows, checkpoint privacy relies on the owner of the data directory, not on its access list.
