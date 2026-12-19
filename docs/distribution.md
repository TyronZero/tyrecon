# Distribution status

The runtime is implemented in Go with a pure-Go SQLite driver and local PDF engine. It does not require Bash, Python, a browser, Docker, WSL or CGO. The build scripts use Python 3 and, for the existing Linux-only script, Bash; these are build-machine requirements, not runtime requirements.

`scripts/package.py` can build Linux AMD64/ARM64, macOS AMD64/ARM64 and Windows AMD64/ARM64 archives locally. It writes SHA-256 checksums, CycloneDX SBOMs derived from the binaries, build information, the AGPL license, attribution and notices. Linux and macOS archives are `.tar.gz`; Windows archives are `.zip`. Only Linux AMD64 is tested natively by the author; see [Testing and platform support](verification.md).

The existing `bash scripts/package-linux.sh dist` remains available for Linux AMD64. On Linux or macOS, verify the archive checksum, extract it, and run `install-local.sh` with the binary, its `binary-checksums.sha256` and a user-owned destination. The shell installer accepts `sha256sum` or `shasum -a 256`. The Windows archive contains `install-local.ps1`. The native CI jobs have installed and run the AMD64 archives on Linux, macOS and Windows; ARM64 archives have only been cross-compiled. Installation does not require administrator privileges when the destination is user-owned.

The first [GitHub pre-release, v0.1.0](https://github.com/tyzero-security/tyrecon/releases/tag/v0.1.0), was published on 2026-12-08. Its tagged [Prepare verified packages run](https://github.com/tyzero-security/tyrecon/actions/runs/47991576463) passed native package tests on Linux, macOS and Windows, built six archives from commit `df643cce0204af9ee633ff068c0a7e30740dc1ab`, checked their SHA-256 hashes and attested all six. The published asset hashes were compared with the verified workflow artifact. ARM64 archives have only been cross-compiled and are not claimed as natively tested.

Version v0.2.0 contains the HTTPS diagnostic change, the Spanish and English interface and the responsive report. Its packages come from the `v0.2.0` tag and its tagged workflow; the published v0.1.0 archives remain unchanged.

Consumers must verify the downloaded archive with `gh attestation verify ARCHIVE --repo tyzero-security/tyrecon --signer-workflow tyzero-security/tyrecon/.github/workflows/release.yml --source-ref refs/tags/vVERSION` before extraction. A checksum shipped with the same archive checks integrity but not origin. The installers do not explicitly remove macOS quarantine or Windows download marks. Native macOS Developer ID signing and notarization, Windows code signing, `.deb` packaging, AUR, Homebrew, Scoop and WinGet are evaluation items. `go install github.com/tyzero-security/tyrecon/cmd/tyrecon@latest` has not been validated and should not be recommended yet.

Before future releases, confirm immutable releases are enabled in repository settings and the protected default branch requires the CI result. Review the tagged commit and publish only archives produced by its tagged workflow. Verify every downloaded archive with `gh attestation verify` before announcing the release. Repository settings and publication are separate from the local build.

## Reviewed release procedure

1. Confirm the version in `scripts/package.py` and the tagged commit on `main`; obtain the owner's authorization before pushing a version tag.
2. Wait for all three native test jobs and the package job in **Prepare verified packages** to pass. Download the `tyrecon-vVERSION` workflow artifact.
3. In the extracted artifact directory, run `sha256sum -c checksums.sha256` on Linux (or the equivalent SHA-256 check on another system). Verify every archive with the `gh attestation verify` command above, using the exact version tag.
4. Create a draft GitHub Release for that tag. Attach the six platform archives and `checksums.sha256`; review the asset names and release notes, then publish with the owner's authorization. The workflow artifact alone is not a public release download.
5. Do not describe the ARM64 archives as natively tested until their platform tests have run. Do not tell users to bypass macOS or Windows security warnings; signing and notarization remain separate work.
