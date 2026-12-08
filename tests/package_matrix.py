import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent.parent

class PackageMatrixTest(unittest.TestCase):
    def test_linux_and_windows_archives_include_verified_binary_and_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run([sys.executable, str(ROOT / 'scripts/package.py'), '--output', directory,
                            '--target', 'linux/amd64', '--target', 'windows/amd64'],
                           cwd=ROOT, check=True, env=os.environ.copy())
            output = Path(directory)
            archives = sorted(output.glob('tyrecon_0.1.1_*'))
            self.assertEqual(len(archives), 2)
            checks = (output / 'checksums.sha256').read_text()
            for archive in archives:
                self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest(), checks)
                if archive.suffix == '.zip':
                    with zipfile.ZipFile(archive) as z:
                        names = z.namelist()
                        self.assertTrue(any(x.endswith('tyrecon.exe') for x in names))
                        self.assertTrue(any(x.endswith('LICENSE') for x in names))
                        self.assertTrue(any(x.endswith('sbom.cdx.json') for x in names))
                        self.assertTrue(any(x.endswith('examples/demo-report.pdf') for x in names))
                else:
                    with tarfile.open(archive) as t:
                        names = t.getnames()
                        self.assertTrue(any(x.endswith('tyrecon') for x in names))
                        self.assertTrue(any(x.endswith('LICENSE') for x in names))
                        self.assertTrue(any(x.endswith('sbom.cdx.json') for x in names))
                        self.assertTrue(any(x.endswith('examples/demo-report.pdf') for x in names))

if __name__ == '__main__':
    unittest.main()
