"""
Unit and HTTP integration tests for SecretSentry Vercel serverless API endpoints.
"""

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

from api.rules import handler as rules_handler
from api.scan import handler as scan_handler


class TestServerlessAPI(unittest.TestCase):
    @staticmethod
    def _start_server(req_handler):
        server = HTTPServer(("127.0.0.1", 0), req_handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port

    def test_rules_get_endpoint(self):
        server, port = self._start_server(rules_handler)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/rules") as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(data["total_rules"], 30)
                self.assertTrue(any(r["rule_id"] == "SEC-AWS-001" for r in data["rules"]))
        finally:
            server.shutdown()
            server.server_close()

    def test_scan_get_health(self):
        server, port = self._start_server(scan_handler)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/scan") as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["status"], "ok")
                self.assertEqual(data["tool"], "SecretSentry")
        finally:
            server.shutdown()
            server.server_close()

    def test_scan_post_detects_and_masks_secrets(self):
        server, port = self._start_server(scan_handler)
        try:
            payload = {
                "filename": "config.py",
                "severity": "LOW",
                "content": (
                    'AWS_KEY = "' + 'AKIA' + 'IOSFODNN7EXAMPLE"\n'
                    'PLACEHOLDER = "your_api_key_here"\n'
                ),
            }
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/scan",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["summary"]["total_findings"], 1)
                self.assertEqual(data["summary"]["high"], 1)
                finding = data["findings"][0]
                self.assertEqual(finding["rule_id"], "SEC-AWS-001")
                self.assertNotIn("line_content", finding)
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", finding["masked_secret"])
        finally:
            server.shutdown()
            server.server_close()

    def test_scan_post_severity_filter(self):
        server, port = self._start_server(scan_handler)
        try:
            payload = {
                "filename": "app.py",
                "severity": "CRITICAL",
                "content": 'AWS_KEY = "' + 'AKIA' + 'IOSFODNN7EXAMPLE"\n',
            }
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/scan",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["summary"]["total_findings"], 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_scan_post_validation_errors(self):
        server, port = self._start_server(scan_handler)
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/scan",
                data=json.dumps({"content": "   "}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_public_html_and_vercel_config_exist(self):
        root = Path(__file__).resolve().parent.parent
        self.assertTrue((root / "vercel.json").is_file())
        self.assertTrue((root / "public" / "index.html").is_file())
        vercel_cfg = json.loads((root / "vercel.json").read_text(encoding="utf-8"))
        self.assertEqual(vercel_cfg["outputDirectory"], "public")


if __name__ == "__main__":
    unittest.main()
