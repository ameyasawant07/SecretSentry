"""
Unit tests for SecretSentry file and folder scanner.
"""

import tempfile
import unittest
from pathlib import Path
from scanner.file_scanner import FileScanner
from scanner.severity import Severity


class TestFileScanner(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_single_file_scan(self):
        test_file = self.root_path / "app.py"
        test_file.write_text('api_key = "AIzaSyD-9876543210zyxwvutsrqponmlkjihgfedcba"[:39]\n', encoding="utf-8")

        scanner = FileScanner()
        findings, stats = scanner.scan_targets([str(test_file)])

        self.assertEqual(stats.total_files_scanned, 1)
        self.assertEqual(stats.total_findings, 1)
        self.assertEqual(findings[0].rule_id, "SEC-GCP-001")

    def test_recursive_directory_scan(self):
        sub1 = self.root_path / "src"
        sub2 = self.root_path / "src" / "utils"
        sub2.mkdir(parents=True)

        (sub1 / "main.py").write_text('secret = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")
        (sub2 / "helper.js").write_text('const clean = "hello world";\n', encoding="utf-8")

        scanner = FileScanner()
        findings, stats = scanner.scan_targets([str(self.root_path)])

        self.assertEqual(stats.total_files_scanned, 2)
        self.assertEqual(stats.total_findings, 1)
        self.assertEqual(findings[0].file_name, "main.py")

    def test_excluded_directories(self):
        git_dir = self.root_path / ".git"
        node_dir = self.root_path / "node_modules"
        venv_dir = self.root_path / "venv"
        custom_dir = self.root_path / "my_excluded_folder"

        for d in (git_dir, node_dir, venv_dir, custom_dir):
            d.mkdir(parents=True)
            (d / "secret.py").write_text('secret = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")

        scanner = FileScanner(custom_exclusions={"my_excluded_folder"})
        findings, stats = scanner.scan_targets([str(self.root_path)])

        self.assertEqual(len(findings), 0)
        self.assertEqual(stats.total_files_scanned, 0)

    def test_binary_file_exclusion(self):
        bin_file = self.root_path / "compiled.bin"
        # Write binary content containing null bytes and fake secret pattern
        bin_file.write_bytes(b"\x00\x01\x02ghp_1234567890abcdefghijklmnopqrstuvwx\x00\xff")

        scanner = FileScanner()
        findings, stats = scanner.scan_targets([str(bin_file)])

        self.assertEqual(len(findings), 0)
        self.assertEqual(stats.total_files_scanned, 0)

    def test_custom_extension_filtering(self):
        py_file = self.root_path / "script.py"
        txt_file = self.root_path / "notes.txt"

        py_file.write_text('token = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")
        txt_file.write_text('token = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n', encoding="utf-8")

        # Scan only .txt files
        scanner = FileScanner(custom_extensions={".txt"})
        findings, stats = scanner.scan_targets([str(self.root_path)])

        self.assertEqual(stats.total_files_scanned, 1)
        self.assertEqual(findings[0].file_name, "notes.txt")

    def test_large_file_skipping(self):
        large_file = self.root_path / "large.py"
        # Create a file larger than 0.001 MB (1 KB limit)
        large_file.write_text("A" * 5000, encoding="utf-8")

        scanner = FileScanner(max_file_size_mb=0.001)
        findings, stats = scanner.scan_targets([str(large_file)])

        self.assertEqual(stats.total_files_scanned, 0)
        self.assertGreater(stats.total_files_skipped, 0)

    def test_report_file_recursion_prevention(self):
        report_file = self.root_path / "report.html"
        report_file.write_text('<html><body>ghp_1234567890abcdefghijklmnopqrstuvwx</body></html>', encoding="utf-8")

        scanner = FileScanner()
        findings, stats = scanner.scan_targets([str(self.root_path)])

        self.assertEqual(len(findings), 0)

    def test_min_severity_filter(self):
        src_file = self.root_path / "creds.py"
        src_file.write_text(
            '# Medium finding\napi_key = "abcde1234567890fghij"\n'
            '# High finding\nghp = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n',
            encoding="utf-8"
        )

        scanner_high = FileScanner(min_severity=Severity.HIGH)
        findings, stats = scanner_high.scan_targets([str(src_file)])

        self.assertEqual(stats.total_findings, 1)
        self.assertEqual(findings[0].rule_id, "SEC-GIT-001")

    def test_invalid_target_handling(self):
        scanner = FileScanner()
        non_existent = str(self.root_path / "non_existent_path_xyz")
        findings, stats = scanner.scan_targets([non_existent])

        self.assertEqual(len(findings), 0)
        self.assertEqual(len(stats.skipped_reasons), 1)
        self.assertIn("does not exist", stats.skipped_reasons[0])


if __name__ == "__main__":
    unittest.main()
