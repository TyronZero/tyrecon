# Distribution status

The runtime is implemented in Go with a pure-Go SQLite driver and local PDF engine. It does not require Bash, Python, a browser, Docker, WSL or CGO. The build scripts use Python 3 and, for the existing Linux-only script, Bash; these are build-machine requirements, not runtime requirements.

`scripts/package.py` can build Linux AMD64/ARM64, macOS AMD64/ARM64 and Windows AMD64/ARM64 archives locally. It writes SHA-256 checksums, CycloneDX SBOMs derived from the binaries, build information, the AGPL license, attribution and notices. Linux and macOS archives are `.tar.gz`; Windows archives are `.zip`. All targets require native runtime verification before official support is claimed.

The existing `bash scripts/package-linux.sh dist` remains available for Linux AMD64. On Linux or macOS, verify the archive checksum, extract it, and run `install-local.sh` with the binary, its `binary-checksums.sha256` and a user-owned destination. The shell installer accepts `sha256sum` or `shasum -a 256`. The Windows archive contains `install-local.ps1`. The native CI jobs have installed and run the AMD64 archives on Linux, macOS and Windows; ARM64 archives have only been cross-compiled. Installation does not require administrator privileges when the destination is user-owned.

No GitHub release has been published. `.github/workflows/release.yml` prepares packages for version tags, verifies that the tagged commit is in `main`, runs native package tests on Linux, macOS and Windows, and requests GitHub build provenance attestations. Its first remote run and verification remain pending. Publication is a separate, reviewed action. Consumers must verify the downloaded archive with `gh attestation verify ARCHIVE --repo TyronZero/tyrecon --signer-workflow TyronZero/tyrecon/.github/workflows/release.yml --source-ref refs/tags/vVERSION` before extraction. A checksum shipped with the same archive checks integrity but not origin. The installers no longer explicitly remove macOS quarantine or Windows download marks. Native macOS Developer ID signing and notarization, Windows code signing, `.deb` packaging, AUR, Homebrew, Scoop and WinGet are evaluation items. `go install github.com/TyronZero/tyrecon/cmd/tyrecon@latest` must be tested after publication before it is recommended.

Before the first release, enable immutable releases in repository settings, require the CI result on the protected default branch, review the tagged commit, and publish only archives produced by the tagged workflow. Check one downloaded archive with `gh attestation verify` before announcing the release. These are remote repository settings and publication steps, not performed by the local build.

## Reviewed release procedure

1. Confirm the version in `scripts/package.py` and the tagged commit on `main`; obtain the owner's authorization before pushing a version tag.
2. Wait for all three native test jobs and the package job in **Prepare verified packages** to pass. Download the `tyrecon-vVERSION` workflow artifact.
3. In the extracted artifact directory, run `sha256sum -c checksums.sha256` on Linux (or the equivalent SHA-256 check on another system). Verify at least one archive with the `gh attestation verify` command above, using the exact version tag.
4. Create a draft GitHub Release for that tag. Attach the six platform archives and `checksums.sha256`; review the asset names and release notes, then publish with the owner's authorization. The workflow artifact alone is not a public release download.
5. Do not describe the ARM64 archives as natively tested until their platform tests have run. Do not tell users to bypass macOS or Windows security warnings; signing and notarization remain separate work.
