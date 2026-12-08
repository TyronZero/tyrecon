#!/usr/bin/env python3
"""Check that linked Go modules expose a local license file."""
import json
import os
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 2:
    raise SystemExit('Usage: check_licenses.py BINARY')
go = os.environ.get('TYRECON_GO_BIN', 'go')
info = subprocess.run([go, 'version', '-m', sys.argv[1]], check=True, text=True, capture_output=True)
linked = set()
for line in info.stdout.splitlines():
    fields = line.strip().split('\t')
    if len(fields) >= 3 and fields[0] == 'dep':
        linked.add((fields[1], fields[2]))
modules = subprocess.run([go, 'list', '-m', '-json', 'all'], check=True, text=True, capture_output=True)
decoder = json.JSONDecoder()
text = modules.stdout
locations = {}
while text.strip():
    item, consumed = decoder.raw_decode(text.lstrip())
    text = text.lstrip()[consumed:]
    locations[(item['Path'], item.get('Version', ''))] = item.get('Dir', '')
# Modules whose archive omits the license file but whose upstream license was verified by hand and is
# recorded in THIRD_PARTY_NOTICES.md. Pinned to the exact version: any bump must be reviewed again.
VERIFIED_UPSTREAM = {('github.com/mattn/go-localereader', 'v0.0.1')}
notices = (Path(__file__).resolve().parent.parent / 'THIRD_PARTY_NOTICES.md').read_text(encoding='utf-8')
missing = []
for name, version in sorted(linked):
    if (name, version) in VERIFIED_UPSTREAM and name in notices and 'verified upstream' in notices:
        continue
    location = locations.get((name, version), '')
    directory = Path(location) if location else None
    if not directory or not directory.is_dir() or not any(
        child.is_file() and (child.name.lower().startswith('license') or child.name.lower().startswith('licence') or child.name.lower().startswith('copying'))
        for child in directory.iterdir()
    ):
        missing.append(f'{name}@{version}')
if missing:
    print('Missing license files: ' + ', '.join(missing), file=sys.stderr)
    raise SystemExit(1)
print(f'linked modules checked: {len(linked)} (license-file presence only)')
