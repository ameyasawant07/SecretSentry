"""
SecretSentry - Vercel Serverless Rules Endpoint (/api/rules)
Exposes all active detection rules as JSON using Python's standard library.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scanner.patterns import ALL_RULES


def get_rules_payload() -> Dict[str, Any]:
    """Serialize registered detection rules into a JSON-friendly structure."""
    rules_list = [
        {
            "rule_id": r.rule_id,
            "name": r.name,
            "category": r.category,
            "severity": r.severity.value,
            "description": r.description,
            "remediation": r.remediation,
        }
        for r in ALL_RULES
    ]
    return {
        "tool": {"name": "SecretSentry", "version": "1.0.0"},
        "total_rules": len(rules_list),
        "rules": rules_list,
    }


class handler(BaseHTTPRequestHandler):
    """Vercel Python serverless handler for /api/rules."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Suppress default stderr access logging in serverless/test runs."""
        return

    def do_GET(self) -> None:
        body = json.dumps(get_rules_payload(), ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(body)
