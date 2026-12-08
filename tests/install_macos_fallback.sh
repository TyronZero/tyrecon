#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "$0")/.." && pwd)
lab_dir=$(mktemp -d)
trap 'rm -rf "$lab_dir"' EXIT
mkdir "$lab_dir/bin"
for name in basename awk mkdir mktemp cp chmod mv rm cut; do
  ln -s "$(command -v "$name")" "$lab_dir/bin/$name"
done
printf '#!/bin/sh\nexec %s "$4"\n' "$(command -v sha256sum)" > "$lab_dir/bin/shasum"
chmod 700 "$lab_dir/bin/shasum"
printf '#!/bin/sh\necho TyZero\n' > "$lab_dir/tyrecon"
chmod 700 "$lab_dir/tyrecon"
sha256sum "$lab_dir/tyrecon" | awk '{print $1 "  tyrecon"}' > "$lab_dir/checksums.sha256"

PATH="$lab_dir/bin" /bin/bash "$project_root/scripts/install-local.sh" \
  "$lab_dir/tyrecon" "$lab_dir/checksums.sha256" "$lab_dir/installed"
"$lab_dir/installed/tyrecon" | grep -q TyZero
