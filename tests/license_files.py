from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent.parent
GO=os.environ.get('TYRECON_GO_BIN','go')

class LicenseFilesTest(unittest.TestCase):
    def test_linked_modules_have_local_license_files(self):
        with tempfile.TemporaryDirectory() as directory:
            binary=Path(directory)/'tyrecon'
            subprocess.run([GO,'build','-o',str(binary),'./cmd/tyrecon'],cwd=ROOT,check=True)
            result=subprocess.run([sys.executable,str(ROOT/'scripts/check_licenses.py'),str(binary)],cwd=ROOT,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertIn('linked modules checked:',result.stdout)

if __name__=='__main__':
    unittest.main()
