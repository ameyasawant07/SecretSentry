"""
SecretSentry - Unified Vercel Python Serverless Entrypoint (api.index:handler)
Handles /api/scan, /api/rules, and fallback serving for / (public/index.html)
using only Python's standard library.
"""

import json
import sys
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scanner.detection_engine import DetectionEngine
from scanner.patterns import ALL_RULES
from scanner.severity import Severity

MAX_BODY_BYTES = 512 * 1024  # 512 KB snippet limit
PUBLIC_INDEX_PATH = ROOT_DIR / "public" / "index.html"


def _send_json(
    req_handler: BaseHTTPRequestHandler,
    status_code: int,
    payload: Dict[str, Any],
    cache_control: str = "no-store",
) -> None:
    """Serialize payload as UTF-8 JSON and write HTTP response."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_handler.send_response(status_code)
    req_handler.send_header("Content-Type", "application/json; charset=utf-8")
    req_handler.send_header("Content-Length", str(len(body)))
    req_handler.send_header("Cache-Control", cache_control)
    req_handler.end_headers()
    req_handler.wfile.write(body)


def _send_html(req_handler: BaseHTTPRequestHandler, html_bytes: bytes) -> None:
    """Write HTML response."""
    req_handler.send_response(200)
    req_handler.send_header("Content-Type", "text/html; charset=utf-8")
    req_handler.send_header("Content-Length", str(len(html_bytes)))
    req_handler.end_headers()
    req_handler.wfile.write(html_bytes)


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


def process_scan_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input payload, run DetectionEngine, and return sanitized response."""
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")

    content = payload.get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Field 'content' must be a non-empty string.")

    filename = str(payload.get("filename") or "snippet.txt").strip() or "snippet.txt"
    severity_raw = str(payload.get("severity") or "LOW").strip()
    min_severity = Severity.from_string(severity_raw)

    t_start = time.perf_counter()
    engine = DetectionEngine()
    raw_findings = engine.scan_content(content, filename, Path(filename).name)
    findings = [f for f in raw_findings if f.severity >= min_severity]
    duration = round(time.perf_counter() - t_start, 4)

    # Never return raw unmasked line_content in API responses
    sanitized_findings = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity.value] += 1
        item = f.to_dict()
        item.pop("line_content", None)
        sanitized_findings.append(item)

    return {
        "tool": {"name": "SecretSentry", "version": "1.0.0"},
        "filename": filename,
        "min_severity": min_severity.value,
        "duration_seconds": duration,
        "summary": {
            "total_findings": len(sanitized_findings),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
        },
        "findings": sanitized_findings,
    }


class handler(BaseHTTPRequestHandler):
    """Vercel Python serverless handler."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Suppress default stderr access logging in serverless/test runs."""
        return

    def do_GET(self) -> None:
        route = urlparse(self.path).path.rstrip("/") or "/"

        if route in {"/", "/index.html"}:
            if PUBLIC_INDEX_PATH.is_file():
                _send_html(self, PUBLIC_INDEX_PATH.read_bytes())
            else:
                _send_json(self, 404, {"error": "Web UI index.html not found."})
            return

        if route == "/api/rules":
            _send_json(self, 200, get_rules_payload(), cache_control="public, max-age=300")
            return

        if route in {"/api", "/api/index", "/api/scan", "/api/health"}:
            _send_json(
                self,
                200,
                {
                    "status": "ok",
                    "tool": "SecretSentry",
                    "version": "1.0.0",
                    "endpoints": {
                        "scan": "POST /api/scan",
                        "rules": "GET /api/rules",
                    },
                },
            )
            return

        _send_json(self, 404, {"error": f"Unknown route: {route}"})

    def do_POST(self) -> None:
        route = urlparse(self.path).path.rstrip("/") or "/"
        if route not in {"/api/scan", "/api/index"}:
            _send_json(self, 404, {"error": f"POST not supported on route: {route}"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            _send_json(self, 400, {"error": "Invalid Content-Length header."})
            return

        if content_length <= 0:
            _send_json(self, 400, {"error": "Empty request body. Provide JSON with 'content'."})
            return

        if content_length > MAX_BODY_BYTES:
            _send_json(self, 413, {"error": "Payload exceeds maximum 512 KB snippet size."})
            return

        try:
            raw_bytes = self.rfile.read(content_length)
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _send_json(self, 400, {"error": "Malformed UTF-8 or invalid JSON body."})
            return

        try:
            result = process_scan_request(payload)
        except ValueError as exc:
            _send_json(self, 400, {"error": str(exc)})
            return
        except Exception:
            _send_json(self, 500, {"error": "Internal scanner error."})
            return

        _send_json(self, 200, result)
