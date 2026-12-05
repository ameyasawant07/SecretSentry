"""
Unit tests for SecretSentry report generators (TXT, JSON, HTML).
"""

import json
import tempfile
import unittest
from pathlib import Path

from scanner.severity import Severity
from scanner.detection_engine import Finding
from scanner.file_scanner import ScanStatistics
from reports.txt_report import generate_txt_report, save_txt_report
from reports.json_report import generate_json_report, save_json_report
from reports.html_report import generate_html_report, save_html_report


class TestReports(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.out_dir = Path(self.temp_dir.name)

        self.sample_finding = Finding(
            category="Cloud Infrastructure",
            severity=Severity.HIGH,
            file_path="/workspace/config.py",
            file_name="config.py",
            line_number=42,
            rule_id="SEC-AWS-001",
            rule_name="AWS Access Key ID",
            masked_secret="AKIA************MPLE",
            line_content='aws_access_key = "AKIAIOSFODNN7EXAMPLE"',
            masked_line='aws_access_key = "AKIA************MPLE"',
            explanation="Detected AWS Access Key ID",
            remediation="Rotate this key in AWS IAM",
        )

        self.stats = ScanStatistics(
            total_files_scanned=5,
            total_files_skipped=1,
            total_findings=1,
            high_count=1,
            duration_seconds=0.1234,
            start_time="2026-11-20T12:00:00Z",
            end_time="2026-11-20T12:00:01Z",
            targets=["/workspace"],
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_txt_report_generation(self):
        txt = generate_txt_report([self.sample_finding], self.stats, "Test Project")
        self.assertIn("SECRETSENTRY", txt)
        self.assertIn("Test Project", txt)
        self.assertIn("SEC-AWS-001", txt)
        self.assertIn("AKIA************MPLE", txt)
        self.assertIn("Line 42", txt)
        self.assertIn("REMEDIATION ROADMAP", txt)

    def test_json_report_generation(self):
        json_str = generate_json_report([self.sample_finding], self.stats, "Test Project")
        data = json.loads(json_str)

        self.assertEqual(data["tool"]["name"], "SecretSentry")
        self.assertEqual(data["scan_metadata"]["project_name"], "Test Project")
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["rule_id"], "SEC-AWS-001")
        self.assertEqual(data["findings"][0]["severity"], "HIGH")

    def test_html_report_generation_and_xss_safety(self):
        # Create a malicious payload in finding to verify HTML escaping
        xss_finding = Finding(
            category="XSS Test",
            severity=Severity.CRITICAL,
            file_path="/workspace/<script>alert(1)</script>.py",
            file_name="<script>alert(1)</script>.py",
            line_number=1,
            rule_id="SEC-KEY-001",
            rule_name="Malicious <tag> Rule",
            masked_secret="MIIE<script>alert(2)</script>",
            line_content='malicious = "<script>"',
            masked_line='malicious = "&lt;script&gt;"',
            explanation="Threat with <img src=x onerror=alert(3)>",
            remediation="Fix it <script>",
        )

        html_out = generate_html_report([xss_finding], self.stats, "Test & <Script>")

        # Ensure unescaped injection tags are NOT present
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertNotIn("<script>alert(2)</script>", html_out)
        self.assertNotIn("<img src=x onerror=alert(3)>", html_out)

        # Ensure escaped versions exist
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("Test &amp; &lt;Script&gt;", html_out)

        # Check core UI elements
        self.assertIn("class=\"finding-card", html_out)
        self.assertIn("badge-critical", html_out)
        self.assertIn("searchInput", html_out)

    def test_save_reports_and_overwrite_protection(self):
        txt_file = self.out_dir / "report.txt"
        json_file = self.out_dir / "report.json"
        html_file = self.out_dir / "report.html"

        save_txt_report([self.sample_finding], self.stats, txt_file)
        save_json_report([self.sample_finding], self.stats, json_file)
        save_html_report([self.sample_finding], self.stats, html_file)

        self.assertTrue(txt_file.exists())
        self.assertTrue(json_file.exists())
        self.assertTrue(html_file.exists())

        # Overwrite without force should raise FileExistsError
        with self.assertRaises(FileExistsError):
            save_txt_report([self.sample_finding], self.stats, txt_file, force=False)

        with self.assertRaises(FileExistsError):
            save_json_report([self.sample_finding], self.stats, json_file, force=False)

        with self.assertRaises(FileExistsError):
            save_html_report([self.sample_finding], self.stats, html_file, force=False)

        # Overwrite with force should succeed
        save_txt_report([self.sample_finding], self.stats, txt_file, force=True)
        save_json_report([self.sample_finding], self.stats, json_file, force=True)
        save_html_report([self.sample_finding], self.stats, html_file, force=True)


if __name__ == "__main__":
    unittest.main()
