# Testing and platform support

## Automated tests

`go test ./...` and `go vet ./...` run on every change on Linux, macOS and Windows runners. The suite covers scope validation, DNS validation and wildcard control, source retries, report rendering in every format, escaping of data that comes from scanned hosts, checkpoints and resume, and the update command. A separate check looks for secrets and for missing license files.

Banner probes are tested against recorded responses in `fixtures/probes`, which are synthetic. Scans in the tests use the reserved domain `example.com` and documentation address ranges, never real infrastructure.

## Platforms

| Platform | Status |
|---|---|
| Linux AMD64 | Used day to day: tests, packaging, installer and real scans. |
| Linux ARM64, macOS AMD64/ARM64, Windows AMD64/ARM64 | Cross-compiled and tested in CI. Archive installation has had little real-world use. |

On Windows the console is switched to UTF-8, and report file names avoid reserved device names (`aux`, `con`, `nul`, `com1`). The Windows update path was exercised under Wine, not on a native machine.

## Packaging

Archives are built with `-trimpath`, ship with SHA-256 checksums and a CycloneDX SBOM, and are checked by the installer before anything is copied. A tampered archive is rejected by the installer test.

## What is not covered

- Probes for SMB, RPC, NetBIOS, Oracle, MSSQL and MongoDB; these ports are reported as unconfirmed.
- Access-list inspection of the checkpoint directory on Windows.
- Performance on very large domains. Scans are bounded by time and request limits rather than tuned for size.

## Reporting a problem

Open an issue with the version (`tyrecon version`), the platform and the command you ran. Do not include client data or real domains; see [SECURITY.md](../SECURITY.md) for vulnerabilities.
