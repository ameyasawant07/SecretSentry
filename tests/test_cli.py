"""
Unit and integration tests for SecretSentry command-line interface.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)
        self.cli_path = Path(__file__).resolve().parent.parent / "secretsentry.py"

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_cli(self, args):
        cmd = [sys.executable, str(self.cli_path)] + args
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return result

    def test_help(self):
        res = self.run_cli(["--help"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("SecretSentry", res.stdout)
        self.assertIn("scan", res.stdout)
        self.assertIn("list-rules", res.stdout)

    def test_version(self):
        res = self.run_cli(["--version"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("SecretSentry 1.0.0", res.stdout)

    def test_list_rules(self):
        res = self.run_cli(["list-rules"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("SEC-AWS-001", res.stdout)
        self.assertIn("SEC-KEY-001", res.stdout)
        self.assertIn("SEC-GIT-001", res.stdout)

    def test_scan_clean_directory(self):
        clean_file = self.dir_path / "clean.py"
        clean_file.write_text("print('hello world')\n", encoding="utf-8")

        res = self.run_cli(["scan", str(self.dir_path)])
        self.assertEqual(res.returncode, 0)
        self.assertIn("Files Scanned:    1", res.stdout)
        self.assertIn("TOTAL FINDINGS:   0", res.stdout)

    def test_scan_vulnerable_directory(self):
        vuln_file = self.dir_path / "app.py"
        vuln_file.write_text('key = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")

        res = self.run_cli(["scan", str(self.dir_path)])
        self.assertEqual(res.returncode, 1)
        self.assertIn("TOTAL FINDINGS:   1", res.stdout)
        self.assertIn("SEC-GIT-001", res.stdout)

    def test_scan_json_format_stdout(self):
        vuln_file = self.dir_path / "app.py"
        vuln_file.write_text('key = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")

        res = self.run_cli(["scan", str(self.dir_path), "--format", "json", "--quiet"])
        self.assertEqual(res.returncode, 1)
        self.assertIn('"tool":', res.stdout)
        self.assertIn('"SEC-GIT-001"', res.stdout)

    def test_scan_html_output_file(self):
        vuln_file = self.dir_path / "app.py"
        vuln_file.write_text('key = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")
        out_file = self.dir_path / "report.html"

        res = self.run_cli(["scan", str(self.dir_path), "--output", str(out_file)])
        self.assertEqual(res.returncode, 1)
        self.assertTrue(out_file.exists())
        content = out_file.read_text(encoding="utf-8")
        self.assertIn("<!DOCTYPE html>", content)
        self.assertIn("SEC-GIT-001", content)

    def test_scan_invalid_severity(self):
        res = self.run_cli(["scan", str(self.dir_path), "--severity", "SUPER_CRITICAL"])
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
