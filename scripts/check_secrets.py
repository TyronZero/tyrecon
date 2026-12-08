#!/usr/bin/env python3
"""Small local secret-pattern gate; prints paths only, never matched values."""
from pathlib import Path
import re
import sys

PATTERNS = (
    re.compile(rb'\bgh[pousr]_[A-Za-z0-9]{20,}\b'),
    re.compile(rb'\bAKIA[A-Z0-9]{16}\b'),
    re.compile(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
)
SKIP = {'.git', 'dist', 'reports', '.tyrecon', '__pycache__'}

def main():
    if len(sys.argv) != 2:
        raise SystemExit('Usage: check_secrets.py DIRECTORY')
    root = Path(sys.argv[1]).resolve()
    if not root.is_dir():
        raise SystemExit('Not a directory')
    findings = []
    for path in root.rglob('*'):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP for part in relative.parts) or path.stat().st_size > 4_000_000:
            continue
        data = path.read_bytes()
        if any(pattern.search(data) for pattern in PATTERNS):
            findings.append(str(relative))
    if findings:
        print('Potential secrets in: ' + ', '.join(sorted(findings)), file=sys.stderr)
        return 1
    print('No matching secret patterns found')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
