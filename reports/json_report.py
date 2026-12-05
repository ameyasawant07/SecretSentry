"""
SecretSentry - JSON Report Generator
Generates machine-parseable JSON reports for CI/CD integration and automated audits.
"""

import json
from pathlib import Path
from typing import List, Dict, Any
from scanner.detection_engine import Finding
from scanner.file_scanner import ScanStatistics


def generate_json_dict(
    findings: List[Finding],
    stats: ScanStatistics,
    project_name: str = "SecretSentry Security Scan"
) -> Dict[str, Any]:
    """Build the JSON data structure representing the security report."""
    return {
        "tool": {
            "name": "SecretSentry",
            "version": "1.0.0",
            "description": "Code Secret Scanner - Zero-Cost Offline Cybersecurity Utility",
            "offline_mode": True,
        },
        "scan_metadata": {
            "project_name": project_name,
            "start_time": stats.start_time,
            "end_time": stats.end_time,
            "duration_seconds": stats.duration_seconds,
            "scanned_targets": stats.targets,
            "total_files_scanned": stats.total_files_scanned,
            "total_files_skipped": stats.total_files_skipped,
            "skipped_reasons": stats.skipped_reasons,
        },
        "summary": {
            "total_findings": stats.total_findings,
            "critical": stats.critical_count,
            "high": stats.high_count,
            "medium": stats.medium_count,
            "low": stats.low_count,
        },
        "findings": [f.to_dict() for f in findings],
    }


def generate_json_report(
    findings: List[Finding],
    stats: ScanStatistics,
    project_name: str = "SecretSentry Security Scan",
    indent: int = 2
) -> str:
    """Serialize the report to a formatted JSON string."""
    data = generate_json_dict(findings, stats, project_name)
    return json.dumps(data, indent=indent, ensure_ascii=False)


def save_json_report(
    findings: List[Finding],
    stats: ScanStatistics,
    output_path: Path,
    force: bool = False,
    project_name: str = "SecretSentry Security Scan"
) -> Path:
    """Save JSON report to disk with safe file protection."""
    output_path = output_path.resolve()
    if output_path.exists() and not force:
        raise FileExistsError(
            f"Output file '{output_path}' already exists. Use --force to overwrite."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_content = generate_json_report(findings, stats, project_name)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return output_path
