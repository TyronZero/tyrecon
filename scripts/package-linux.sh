#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo 'Uso: package-linux.sh DIRECTORIO_SALIDA' >&2
  exit 2
fi
project_root=$(cd "$(dirname "$0")/.." && pwd)
output=$1
go_binary=${TYRECON_GO_BIN:-go}
mkdir -p -- "$output"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bundle="$work/tyrecon_0.2.0_linux_amd64"
mkdir -p "$bundle"
(cd "$project_root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_binary" build -trimpath -ldflags='-s -w' -o "$bundle/tyrecon" ./cmd/tyrecon)
TYRECON_GO_BIN="$go_binary" python3 "$project_root/scripts/sbom.py" "$bundle/tyrecon" "$bundle/sbom.cdx.json"
cp "$project_root/README.md" "$project_root/README.es.md" "$project_root/LICENSE" "$project_root/NOTICE" "$project_root/AUTHORS.md" "$project_root/TRADEMARK.md" "$project_root/CHANGELOG.md" "$project_root/THIRD_PARTY_NOTICES.md" "$bundle/"
cp "$project_root/scripts/install-local.sh" "$project_root/scripts/install-local.ps1" "$bundle/"
cp -r "$project_root/examples" "$bundle/"
(cd "$bundle" && sha256sum tyrecon > binary-checksums.sha256)
archive="$output/tyrecon_0.2.0_linux_amd64.tar.gz"
tar -C "$work" -czf "$archive" tyrecon_0.2.0_linux_amd64
(cd "$output" && sha256sum "$(basename "$archive")" > checksums.sha256)
echo "$archive"
