#!/usr/bin/env python3
"""Generate a CycloneDX component inventory from a built Go binary."""
import json
import os
import subprocess
import sys
import uuid

if len(sys.argv) != 3:
    raise SystemExit("Uso: sbom.py BINARIO SALIDA_JSON")
go_binary = os.environ.get("TYRECON_GO_BIN", "go")
result = subprocess.run([go_binary, "version", "-m", sys.argv[1]], check=True, text=True, capture_output=True)
components = []
for line in result.stdout.splitlines():
    fields = line.strip().split("\t")
    if len(fields) >= 3 and fields[0] == "dep":
        name, version = fields[1:3]
        purl = f"pkg:golang/{name}@{version}"
        components.append({"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl})
if not components:
    raise SystemExit("No se encontraron dependencias Go en el binario")
sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "tyrecon", "version": "0.2.0", "author": "TyZero", "licenses": [{"license": {"id": "AGPL-3.0-only"}}]}},
    "components": components,
}
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    json.dump(sbom, stream, ensure_ascii=False, indent=2)
    stream.write("\n")
