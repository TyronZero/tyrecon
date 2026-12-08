#!/usr/bin/env python3
"""Build local cross-platform archives. Does not publish releases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = '0.1.0'
TARGETS = ('linux/amd64', 'linux/arm64', 'darwin/amd64', 'darwin/arm64', 'windows/amd64', 'windows/arm64')
TOP = ('README.md', 'README.es.md', 'LICENSE', 'DISCLAIMER.md')  # what the user sees first
INFO = ('NOTICE', 'AUTHORS.md', 'THIRD_PARTY_NOTICES.md', 'TRADEMARK.md', 'CHANGELOG.md')  # kept in info/

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser(description='Build tyrecon archives locally')
    parser.add_argument('--output', default='dist')
    parser.add_argument('--target', action='append', choices=TARGETS)
    args = parser.parse_args()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    go = os.environ.get('TYRECON_GO_BIN', 'go')
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, check=True,
                            text=True, capture_output=True).stdout.strip()
    archives = []
    for target in args.target or TARGETS:
        system, arch = target.split('/')
        stem = f'tyrecon_{VERSION}_{system}_{arch}'
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary) / stem
            stage.mkdir()
            binary = stage / ('tyrecon.exe' if system == 'windows' else 'tyrecon')
            env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED='0')
            subprocess.run([go, 'build', '-trimpath', '-ldflags=-s -w', '-o', str(binary),
                            './cmd/tyrecon'], cwd=ROOT, env=env, check=True)
            info = stage / 'info'
            info.mkdir()
            for name in TOP:
                shutil.copy2(ROOT / name, stage / name)
            for name in INFO:
                shutil.copy2(ROOT / name, info / name)
            shutil.copytree(ROOT / 'examples', stage / 'examples')
            # One installer in plain sight; the technical one it calls lives in info/.
            ext = 'ps1' if system == 'windows' else 'sh'
            shutil.copy2(ROOT / 'scripts' / f'install.{ext}', stage / f'install.{ext}')
            shutil.copy2(ROOT / 'scripts' / f'install-local.{ext}', info / f'install-local.{ext}')
            subprocess.run([sys.executable, str(ROOT / 'scripts/sbom.py'), str(binary),
                            str(info / 'sbom.cdx.json')], cwd=ROOT, env=env, check=True)
            (info / 'build-info.json').write_text(json.dumps({
                'version': VERSION, 'commit': commit, 'goos': system,
                'goarch': arch, 'cgo_enabled': False,
                'creator': 'TyZero',
                'brand': 'TyZero Security'}, indent=2) + '\n', encoding='utf-8', newline='\n')
            (info / 'binary-checksums.sha256').write_text(f'{sha256(binary)}  {binary.name}\n', encoding='utf-8', newline='\n')
            if system == 'windows':
                archive = output / (stem + '.zip')
                with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as stream:
                    for path in sorted(stage.rglob('*')):
                        if path.is_file():
                            stream.write(path, f'{stem}/{path.relative_to(stage).as_posix()}')
            else:
                archive = output / (stem + '.tar.gz')
                with tarfile.open(archive, 'w:gz') as stream:
                    stream.add(stage, arcname=stem)
            archives.append(archive)
            print(archive)
    (output / 'checksums.sha256').write_text(''.join(
        f'{sha256(archive)}  {archive.name}\n' for archive in archives), encoding='utf-8', newline='\n')

if __name__ == '__main__':
    main()
