# Distribution status

The runtime is implemented in Go with a pure-Go SQLite driver and local PDF engine. It does not require Bash, Python, a browser, Docker, WSL or CGO. The build scripts use Python 3 and, for the existing Linux-only script, Bash; these are build-machine requirements, not runtime requirements.

`scripts/package.py` can build Linux AMD64/ARM64, macOS AMD64/ARM64 and Windows AMD64/ARM64 archives locally. It writes SHA-256 checksums, CycloneDX SBOMs derived from the binaries, build information, the AGPL license, attribution and notices. Linux and macOS archives are `.tar.gz`; Windows archives are `.zip`. All targets require native runtime verification before official support is claimed.

The existing `bash scripts/package-linux.sh dist` remains available for Linux AMD64. On Linux or macOS, verify the archive checksum, extract it, and run `install-local.sh` with the binary, its `binary-checksums.sha256` and a user-owned destination. The shell installer accepts `sha256sum` or `shasum -a 256`. The Windows archive contains `install-local.ps1`; its behavior still awaits a Windows CI run with the new native package test. Installation does not require administrator privileges when the destination is user-owned.

No GitHub release has been published. Native macOS signing and notarization, Windows code signing, `.deb` packaging, AUR, Homebrew, Scoop and WinGet are evaluation items. `go install github.com/TyronZero/tyrecon/cmd/tyrecon@latest` must be tested after publication before it is recommended.
