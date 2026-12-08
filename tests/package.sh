#!/usr/bin/env bash
set -euo pipefail
project_root=$(cd "$(dirname "$0")/.." && pwd)
lab_dir=$(mktemp -d)
trap 'rm -rf "$lab_dir"' EXIT
TYRECON_GO_BIN="$(mise where go@1.27.4)/bin/go" "$project_root/scripts/package-linux.sh" "$lab_dir"
archive="$lab_dir/tyrecon_0.1.0_linux_amd64.tar.gz"
test -f "$archive"
(cd "$lab_dir" && sha256sum -c checksums.sha256)
tar -tzf "$archive" | grep -q 'sbom.cdx.json'
tar -tzf "$archive" | grep -q 'tyrecon$'
tar -xzf "$archive" -C "$lab_dir"
bundle="$lab_dir/tyrecon_0.1.0_linux_amd64"
bash "$bundle/install-local.sh" "$bundle/tyrecon" "$bundle/binary-checksums.sha256" "$lab_dir/bin"
"$lab_dir/bin/tyrecon" help | grep -q 'scan'
