from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

class SecretScanTest(unittest.TestCase):
    def test_flags_token_without_printing_it(self):
        with tempfile.TemporaryDirectory() as directory:
            token = 'ghp_' + 'a' * 36
            (Path(directory) / 'sample.txt').write_text(token)
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/check_secrets.py'), directory], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(token, result.stdout + result.stderr)
    def test_clean_directory_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'sample.txt').write_text('No credentials here.')
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/check_secrets.py'), directory], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)

if __name__ == '__main__':
    unittest.main()
