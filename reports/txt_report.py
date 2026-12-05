"""
SecretSentry - Plain Text (TXT) Report Generator
Produces clean, structured ASCII terminal and file reports.
"""

from pathlib import Path
from typing import List
from scanner.detection_engine import Finding
from scanner.file_scanner import ScanStatistics
from scanner.severity import Severity


def generate_txt_report(
    findings: List[Finding],
    stats: ScanStatistics,
    project_name: str = "SecretSentry Security Scan"
) -> str:
    """
    Format scan results as a structured plain text document.
    """
    separator_heavy = "=" * 78
    separator_light = "-" * 78

    lines = [
        separator_heavy,
        f"  SECRETSENTRY - SOURCE CODE SECURITY SCAN REPORT",
        separator_heavy,
        f"  Project Name:       {project_name}",
        f"  Scan Timestamp:     {stats.start_time}",
        f"  Duration:           {stats.duration_seconds} seconds",
        f"  Scanned Targets:    {', '.join(stats.targets) if stats.targets else 'N/A'}",
        f"  Total Files Scanned:{stats.total_files_scanned}",
        f"  Files Skipped:      {stats.total_files_skipped}",
        separator_light,
        "  EXECUTIVE SUMMARY & SEVERITY BREAKDOWN",
        separator_light,
        f"  [!] CRITICAL:       {stats.critical_count:4d}  (Immediate remediation required)",
        f"  [*] HIGH:           {stats.high_count:4d}  (Active tokens & cloud infrastructure)",
        f"  [-] MEDIUM:         {stats.medium_count:4d}  (Generic keys & database credentials)",
        f"  [?] LOW:            {stats.low_count:4d}  (Suspicious patterns for review)",
        separator_light,
        f"  TOTAL FINDINGS:     {stats.total_findings:4d}",
        separator_heavy,
        "",
    ]

    if not findings:
        lines.extend([
            "  [+] CLEAN AUDIT: No exposed credentials or secrets detected.",
            "      Ensure ongoing protection via pre-commit hooks and CI/CD pipelines.",
            "",
            separator_heavy,
        ])
        return "\n".join(lines)

    lines.extend([
        "  DETAILED FINDINGS",
        separator_heavy,
        "",
    ])

    for idx, f in enumerate(findings, start=1):
        lines.extend([
            f"  Finding #{idx:03d} | Severity: [{f.severity.value}] | Category: {f.category}",
            f"  Rule ID:      {f.rule_id} ({f.rule_name})",
            f"  File:         {f.file_path}",
            f"  Location:     Line {f.line_number}",
            f"  Masked Value: {f.masked_secret}",
            f"  Code Context: {f.masked_line}",
            f"  Explanation:  {f.explanation}",
            f"  Remediation:  {f.remediation}",
            separator_light,
            "",
        ])

    lines.extend([
        "  REMEDIATION ROADMAP",
        separator_light,
        "  1. Revoke every active credential identified above immediately.",
        "  2. Remove sensitive secrets from git history using tools like git-filter-repo.",
        "  3. Migrate plaintext configurations to secure vaults (e.g. AWS Secrets Manager,",
        "     HashiCorp Vault, Azure Key Vault, or encrypted .env files).",
        "  4. Rotate cryptographic key pairs and public key associations.",
        separator_heavy,
        "  End of SecretSentry Report",
        separator_heavy,
    ])

    return "\n".join(lines)


def save_txt_report(
    findings: List[Finding],
    stats: ScanStatistics,
    output_path: Path,
    force: bool = False,
    project_name: str = "SecretSentry Security Scan"
) -> Path:
    """Save text report to disk with safe file protection."""
    output_path = output_path.resolve()
    if output_path.exists() and not force:
        raise FileExistsError(
            f"Output file '{output_path}' already exists. Use --force to overwrite."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_content = generate_txt_report(findings, stats, project_name)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return output_path
