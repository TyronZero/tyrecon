"""Exercise the complete offline inventory workflow with a reserved-domain fixture."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class CLISmokeTest(unittest.TestCase):
    def test_inventory_creates_six_reports_and_history(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            binary = work / ('tyrecon.exe' if sys.platform == 'win32' else 'tyrecon')
            subprocess.run(['go', 'build', '-o', str(binary), './cmd/tyrecon'], cwd=ROOT, check=True)
            config = work / 'config.yml'
            config.write_text(f'reports_dir: {json.dumps(str(work / "reports"))}\n'
                              f'database: {json.dumps(str(work / "history.db"))}\n')
            scan = subprocess.run([str(binary), '--lang', 'es', '--config', str(config), 'scan', 'example.com',
                                   '--profile', 'inventory', '--inventory', str(ROOT / 'fixtures/inventory-example.txt')],
                                  cwd=work, check=True, capture_output=True, text=True, encoding='utf-8')
            self.assertIn('Activos únicos: 3', scan.stdout)
            reports = list((work / 'reports').glob('*-example.com'))  # <first-name>-<date>-<time>-<domain>
            self.assertEqual(len(reports), 1)
            for name in ('report.pdf', 'report.html', 'results.json', 'inventory.csv'):
                self.assertTrue((reports[0] / name).is_file(), name)
            result = json.loads((reports[0] / 'results.json').read_text(encoding='utf-8'))
            self.assertEqual(result['creator'], 'TyZero')
            self.assertEqual(len(result['assets']), 3)
            history = subprocess.run([str(binary), '--config', str(config), 'history', 'example.com'],
                                     cwd=work, check=True, capture_output=True, text=True, encoding='utf-8')
            self.assertIn(result['id'], history.stdout)
            english = subprocess.run([str(binary), '--lang', 'en', 'scan', '--help'], cwd=work, check=True, capture_output=True, text=True, encoding='utf-8')
            self.assertIn('Runs reconnaissance and generates reports', english.stdout)


if __name__ == '__main__':
    unittest.main()
