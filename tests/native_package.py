"""Build, verify, install and run an archive on the current CI host."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent.parent


class NativePackageTest(unittest.TestCase):
    def test_current_platform_archive_installs_and_runs(self):
        system = {'Linux': 'linux', 'Darwin': 'darwin', 'Windows': 'windows'}[platform.system()]
        arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}[platform.machine().lower()]
        stem = f'tyrecon_0.1.1_{system}_{arch}'
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / 'archives'
            subprocess.run([sys.executable, str(ROOT / 'scripts/package.py'), '--output', str(output),
                            '--target', f'{system}/{arch}'], cwd=ROOT, check=True)
            archive = output / (stem + ('.zip' if system == 'windows' else '.tar.gz'))
            checksum = (output / 'checksums.sha256').read_text(encoding='utf-8').strip()
            self.assertEqual(checksum, f'{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}')

            extracted = work / 'extracted'
            extracted.mkdir()
            if system == 'windows':
                with zipfile.ZipFile(archive) as package:
                    package.extractall(extracted)
            else:
                with tarfile.open(archive) as package:
                    package.extractall(extracted, filter='data')
            bundle = extracted / stem
            binary = bundle / ('tyrecon.exe' if system == 'windows' else 'tyrecon')
            expected = (bundle / 'info' / 'binary-checksums.sha256').read_text(encoding='utf-8').split()[0]
            self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), expected)
            self.assertEqual(json.loads((bundle / 'info' / 'sbom.cdx.json').read_text(encoding='utf-8'))['bomFormat'], 'CycloneDX')
            installed = work / 'installed'
            if system == 'windows':
                subprocess.run(['pwsh', '-NoProfile', '-File', str(bundle / 'info' / 'install-local.ps1'),
                                '-Binary', str(binary), '-Checksums', str(bundle / 'info' / 'binary-checksums.sha256'),
                                '-Destination', str(installed)], check=True)
            else:
                subprocess.run(['bash', str(bundle / 'info' / 'install-local.sh'), str(binary),
                                str(bundle / 'info' / 'binary-checksums.sha256'), str(installed)], check=True)
            result = subprocess.run([str(installed / binary.name), 'version'], check=True,
                                    capture_output=True, text=True, encoding='utf-8')
            self.assertIn('TyZero', result.stdout)
            self.assertFalse((bundle / 'install-local.sh').exists() or (bundle / 'install-local.ps1').exists(),
                             'the technical installer belongs in info/, not at the top')
            if system != 'windows':  # the one-step installer a non-technical user runs
                home = work / 'home'
                home.mkdir()
                one = subprocess.run(['bash', str(bundle / 'install.sh')], check=True, capture_output=True, text=True,
                                     env=dict(os.environ, HOME=str(home), PATH='/usr/bin:/bin', SHELL='/bin/bash'))
                self.assertTrue((home / '.local/bin/tyrecon').is_file())
                self.assertIn('PATH', one.stdout)  # it explains the one missing step instead of failing silently
                self.assertIn('TyZero', subprocess.run([str(home / '.local/bin/tyrecon'), 'version'], check=True,
                                                       capture_output=True, text=True, encoding='utf-8').stdout)


if __name__ == '__main__':
    unittest.main()
