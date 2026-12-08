#!/usr/bin/env bash
set -euo pipefail
project_root=$(cd "$(dirname "$0")/.." && pwd)
lab_dir=$(mktemp -d)
trap 'rm -rf "$lab_dir"' EXIT
(cd "$project_root" && mise x go@1.27.4 -- go build -o "$lab_dir/tyrecon" ./cmd/tyrecon)
TYRECON_GO_BIN="$(mise where go@1.27.4)/bin/go" python3 "$project_root/scripts/sbom.py" "$lab_dir/tyrecon" "$lab_dir/sbom.json"
python3 - "$lab_dir/sbom.json" <<'PY'
import json,sys
sbom=json.load(open(sys.argv[1]))
assert sbom['bomFormat']=='CycloneDX'
components={x['name']:x['version'] for x in sbom['components']}
assert components['github.com/spf13/cobra']=='v1.10.2'
assert components['modernc.org/sqlite']=='v1.52.0'
PY
