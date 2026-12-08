#!/usr/bin/env bash
set -euo pipefail
project_root=$(cd "$(dirname "$0")/.." && pwd)
lab_dir=$(mktemp -d)
trap 'rm -rf "$lab_dir"' EXIT
printf '#!/bin/sh\necho TyZero\n' > "$lab_dir/tyrecon"
chmod 700 "$lab_dir/tyrecon"
(cd "$lab_dir" && sha256sum tyrecon > checksums.sha256)
"$project_root/scripts/install-local.sh" "$lab_dir/tyrecon" "$lab_dir/checksums.sha256" "$lab_dir/bin"
"$lab_dir/bin/tyrecon" | grep -q TyZero
printf 'tampered' >> "$lab_dir/tyrecon"
if "$project_root/scripts/install-local.sh" "$lab_dir/tyrecon" "$lab_dir/checksums.sha256" "$lab_dir/bin"; then
  echo 'accepted tampered binary' >&2
  exit 1
fi
"$lab_dir/bin/tyrecon" | grep -q TyZero
