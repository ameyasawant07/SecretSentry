"""
SecretSentry - File and Folder Scanner
Manages recursive filesystem traversal, file validation, error handling, and stats.
"""

import os
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Set, Optional, Tuple, Any

from scanner.severity import Severity
from scanner.detection_engine import DetectionEngine, Finding
from scanner.exclusions import (
    is_excluded_directory,
    is_binary_file,
    is_supported_file,
)


@dataclass
class ScanStatistics:
    """Statistics and metadata for a security scan execution."""
    total_files_scanned: int = 0
    total_files_skipped: int = 0
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    start_time: str = ""
    end_time: str = ""
    duration_seconds: float = 0.0
    targets: List[str] = field(default_factory=list)
    skipped_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class FileScanner:
    """
    Coordinates recursive file discovery, safety checks, binary exclusions,
    and secret extraction.
    """

    REPORT_NAMES_TO_IGNORE = {
        "report.html", "report.json", "report.txt",
        "secretsentry_report.html", "secretsentry_report.json", "secretsentry_report.txt"
    }

    def __init__(
        self,
        engine: Optional[DetectionEngine] = None,
        custom_exclusions: Optional[Set[str]] = None,
        custom_extensions: Optional[Set[str]] = None,
        max_file_size_mb: float = 10.0,
        min_severity: Severity = Severity.LOW,
    ):
        self.engine = engine if engine is not None else DetectionEngine()
        self.custom_exclusions = custom_exclusions or set()
        self.custom_extensions = custom_extensions or set()
        self.max_file_size_bytes = int(max_file_size_mb * 1024 * 1024)
        self.min_severity = min_severity

    def scan_file(self, file_path: Path) -> List[Finding]:
        """
        Scan a single file with safety checks and error handling.
        Returns a list of findings matching or exceeding min_severity.
        """
        if not file_path.is_file():
            return []

        # Prevent scanning reports
        if file_path.name.lower() in self.REPORT_NAMES_TO_IGNORE:
            return []

        # Check extension / supported file
        if not is_supported_file(file_path, self.custom_extensions):
            return []

        # Check file size limit
        try:
            stat_info = file_path.stat()
            if stat_info.st_size > self.max_file_size_bytes:
                return []
        except (PermissionError, OSError):
            return []

        # Check if binary
        if is_binary_file(file_path):
            return []

        # Read content safely with fallback encodings
        content = None
        for encoding in ("utf-8", "utf-8-sig", "latin-1"):
            try:
                with open(file_path, "r", encoding=encoding, errors="replace") as f:
                    content = f.read()
                break
            except (PermissionError, OSError):
                return []

        if content is None:
            return []

        # Scan with engine
        str_path = str(file_path.resolve())
        all_findings = self.engine.scan_content(content, str_path, file_path.name)

        # Filter by minimum severity
        return [f for f in all_findings if f.severity >= self.min_severity]

    def scan_targets(self, targets: List[str]) -> Tuple[List[Finding], ScanStatistics]:
        """
        Scan one or multiple filesystem targets (files or folders) recursively.
        """
        stats = ScanStatistics()
        stats.start_time = datetime.now(timezone.utc).isoformat()
        stats.targets = targets
        t_start = time.perf_counter()

        all_findings: List[Finding] = []

        for target_str in targets:
            target_path = Path(target_str).resolve()

            if not target_path.exists():
                stats.skipped_reasons.append(f"Target path does not exist: {target_str}")
                continue

            if target_path.is_file():
                if target_path.name.lower() in self.REPORT_NAMES_TO_IGNORE:
                    stats.total_files_skipped += 1
                    continue
                if not is_supported_file(target_path, self.custom_extensions):
                    stats.total_files_skipped += 1
                    continue
                try:
                    if target_path.stat().st_size > self.max_file_size_bytes:
                        stats.total_files_skipped += 1
                        stats.skipped_reasons.append(f"Skipped large file: {target_path.name}")
                        continue
                except (PermissionError, OSError):
                    stats.total_files_skipped += 1
                    continue
                if is_binary_file(target_path):
                    stats.total_files_skipped += 1
                    continue

                try:
                    findings = self.scan_file(target_path)
                    stats.total_files_scanned += 1
                    all_findings.extend(findings)
                except PermissionError:
                    stats.total_files_skipped += 1
                    stats.skipped_reasons.append(f"Permission denied: {target_str}")
                except Exception as ex:
                    stats.total_files_skipped += 1
                    stats.skipped_reasons.append(f"Error scanning {target_str}: {ex}")
                continue

            # Directory traversal
            if target_path.is_dir():
                for root, dirs, files in os.walk(target_path, topdown=True):
                    dirs[:] = [
                        d for d in dirs
                        if not is_excluded_directory(d, self.custom_exclusions)
                    ]

                    for fname in files:
                        curr_file = Path(root) / fname

                        if fname.lower() in self.REPORT_NAMES_TO_IGNORE:
                            stats.total_files_skipped += 1
                            continue

                        if not is_supported_file(curr_file, self.custom_extensions):
                            continue

                        try:
                            if curr_file.stat().st_size > self.max_file_size_bytes:
                                stats.total_files_skipped += 1
                                stats.skipped_reasons.append(f"Skipped large file: {curr_file.name}")
                                continue
                        except (PermissionError, OSError):
                            stats.total_files_skipped += 1
                            continue

                        if is_binary_file(curr_file):
                            stats.total_files_skipped += 1
                            continue

                        try:
                            file_findings = self.scan_file(curr_file)
                            stats.total_files_scanned += 1
                            all_findings.extend(file_findings)
                        except PermissionError:
                            stats.total_files_skipped += 1
                            stats.skipped_reasons.append(f"Permission denied: {curr_file}")
                        except Exception as ex:
                            stats.total_files_skipped += 1
                            stats.skipped_reasons.append(f"Error scanning {curr_file}: {ex}")

        # Finalize statistics
        t_end = time.perf_counter()
        stats.end_time = datetime.now(timezone.utc).isoformat()
        stats.duration_seconds = round(t_end - t_start, 4)
        stats.total_findings = len(all_findings)

        for finding in all_findings:
            if finding.severity == Severity.CRITICAL:
                stats.critical_count += 1
            elif finding.severity == Severity.HIGH:
                stats.high_count += 1
            elif finding.severity == Severity.MEDIUM:
                stats.medium_count += 1
            elif finding.severity == Severity.LOW:
                stats.low_count += 1

        return all_findings, stats
