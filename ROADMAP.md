# Roadmap and acceptance gates

This roadmap records implementation status, not release promises. A local cross-build is not evidence of native compatibility.

| Area | Current state | Public-preview gate |
|---|---|---|
| Core | Go CLI, IDN scope checks, urlscan.io with optional crt.sh/OTX, bounded common-name DNS discovery, inventory and authorized HTTP/TLS checks | More provider error and cancellation tests; resource limits and native checks |
| Reports | Six formats and evidence; creator attribution added | Larger fixtures, pagination, consistent charts and visual review |
| Persistence | Pure-Go SQLite history and comparison | Native Windows/macOS behavior and file-protection review |
| Packaging | Linux AMD64 package tested; matrix builder and native package test added locally | Run native install and checksum/SBOM tests on each target |
| CI | First remote run passed: three native runner jobs and six cross-build targets; action refs and native package tests added locally | Expanded secret and license checks; verify the updated workflow remotely |
| Rights | Official AGPL text, original creator notice and dependency inventory | Legal review, complete third-party notices, publication approval |
| Repository | Clean single-commit snapshot prepared locally; not yet published | Verify the new history and artifacts, then obtain owner approval before public visibility |

| Port verification | Read-only banner probes confirm FTP, Telnet, MySQL, VNC, Redis, Memcached, Docker API, Elasticsearch (plain HTTP, and HTTPS for 8.x default security), PostgreSQL and RDP; catch-all addresses are flagged | Add probes for SMB, RPC, NetBIOS, Oracle, MSSQL and MongoDB (today they stay "sin confirmar") |

Later work includes infrastructure intelligence, further passive sources, native packages and package-manager distribution. No release date or unsupported platform claim is implied.
