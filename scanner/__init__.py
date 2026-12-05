"""
SecretSentry - Scanner Package
Modular source code secret detection engine.
"""

from scanner.severity import Severity
from scanner.patterns import Rule, ALL_RULES, get_rule_by_id
from scanner.detection_engine import DetectionEngine, Finding, mask_secret
from scanner.file_scanner import FileScanner, ScanStatistics
from scanner.exclusions import (
    DEFAULT_EXCLUDED_DIRS,
    DEFAULT_EXCLUDED_EXTENSIONS,
    DEFAULT_SUPPORTED_EXTENSIONS,
    is_excluded_directory,
    is_binary_file,
    is_supported_file,
    is_placeholder_or_dummy,
)

__all__ = [
    "Severity",
    "Rule",
    "ALL_RULES",
    "get_rule_by_id",
    "DetectionEngine",
    "Finding",
    "mask_secret",
    "FileScanner",
    "ScanStatistics",
    "DEFAULT_EXCLUDED_DIRS",
    "DEFAULT_EXCLUDED_EXTENSIONS",
    "DEFAULT_SUPPORTED_EXTENSIONS",
    "is_excluded_directory",
    "is_binary_file",
    "is_supported_file",
    "is_placeholder_or_dummy",
]
