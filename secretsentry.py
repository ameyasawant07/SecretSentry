#!/usr/bin/env python3
"""
SecretSentry - Code Secret Scanner
Lightweight, offline, zero-cost source-code credential and secret detection utility.
"""

import argparse
import ctypes
import os
import sys
from pathlib import Path
from typing import List, Set, Optional

# Ensure project root is in sys.path
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scanner.severity import Severity
from scanner.patterns import ALL_RULES, Rule
from scanner.detection_engine import Finding
from scanner.file_scanner import FileScanner, ScanStatistics
from reports.txt_report import generate_txt_report, save_txt_report
from reports.json_report import generate_json_report, save_json_report
from reports.html_report import generate_html_report, save_html_report

VERSION = "1.0.0"

# ANSI Color Codes
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"


def enable_windows_ansi() -> bool:
    """Enable virtual terminal processing on Windows consoles."""
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle == 0 or handle == -1:
            return False
        mode = ctypes.c_ulong()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return kernel32.SetConsoleMode(handle, mode.value | 0x0004) != 0
    except Exception:
        return False


class Colorizer:
    """Manages conditional ANSI color output."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def c(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"{code}{text}{RESET}"

    def bold(self, text: str) -> str:
        return self.c(BOLD, text)

    def red(self, text: str) -> str:
        return self.c(RED, text)

    def green(self, text: str) -> str:
        return self.c(GREEN, text)

    def yellow(self, text: str) -> str:
        return self.c(YELLOW, text)

    def blue(self, text: str) -> str:
        return self.c(BLUE, text)

    def magenta(self, text: str) -> str:
        return self.c(MAGENTA, text)

    def cyan(self, text: str) -> str:
        return self.c(CYAN, text)

    def white(self, text: str) -> str:
        return self.c(WHITE, text)

    def dim(self, text: str) -> str:
        return self.c(DIM, text)


def print_banner(c: Colorizer) -> None:
    """Print the SecretSentry startup banner."""
    banner = f"""
{c.cyan('  ____                 _   ____             _              ')}
{c.cyan(' / ___|  ___  ___ _ __| |_/ ___|  ___ _ __ | |_ _ __ _   _ ')}
{c.cyan(' \\___ \\ / _ \\/ __| \'__| __\\___ \\ / _ \\ \'_ \\| __| \'__| | | |')}
{c.cyan('  ___) |  __/ (__| |  | |_ ___) |  __/ | | | |_| |  | |_| |')}
{c.cyan(' |____/ \\___|\\___|_|   \\__|____/ \\___|_| |_|\\__|_|   \\__, |')}
{c.cyan('                                                     |___/ ')}
  {c.bold('SecretSentry')} {c.dim(f'v{VERSION}')} - Offline Code Secret Scanner (Zero-Cost Security)
"""
    print(banner)


def cmd_list_rules(args: argparse.Namespace, c: Colorizer) -> int:
    """List all registered secret detection rules."""
    print(f"\n{c.bold('Registered SecretSentry Detection Rules:')} ({len(ALL_RULES)} active rules)\n")
    header = f"{'Rule ID':<14} | {'Severity':<8} | {'Category':<22} | {'Rule Name'}"
    print(header)
    print("-" * len(header) + "-" * 20)

    for rule in ALL_RULES:
        sev_color = {
            Severity.CRITICAL: c.magenta,
            Severity.HIGH: c.red,
            Severity.MEDIUM: c.yellow,
            Severity.LOW: c.blue,
        }.get(rule.severity, c.white)

        sev_str = sev_color(f"{rule.severity.value:<8}")
        print(f"{c.cyan(rule.rule_id):<23} | {sev_str} | {rule.category:<22} | {rule.name}")

    print(f"\nUse {c.bold('python secretsentry.py scan <path>')} to scan your codebase against these rules.\n")
    return 0


def cmd_scan(args: argparse.Namespace, c: Colorizer) -> int:
    """Execute a source code secret scan."""
    # Parse severity
    min_severity = Severity.LOW
    if args.severity:
        try:
            min_severity = Severity.from_string(args.severity)
        except ValueError as ex:
            print(c.red(f"Error: {ex}"), file=sys.stderr)
            return 2

    # Parse exclusions
    custom_exclusions: Set[str] = set()
    if args.exclude:
        for item in args.exclude.split(","):
            val = item.strip()
            if val:
                custom_exclusions.add(val)

    # Parse extensions
    custom_extensions: Set[str] = set()
    if args.extensions:
        for item in args.extensions.split(","):
            ext = item.strip()
            if ext:
                if not ext.startswith("."):
                    ext = f".{ext}"
                custom_extensions.add(ext)

    # Initialize scanner
    scanner = FileScanner(
        custom_exclusions=custom_exclusions,
        custom_extensions=custom_extensions,
        max_file_size_mb=args.max_size,
        min_severity=min_severity,
    )

    if not args.quiet and args.format != "json":
        print_banner(c)
        targets_str = ", ".join(args.targets)
        print(f"[*] Initiating scan on: {c.bold(targets_str)}")
        print(f"[*] Minimum severity:   {c.bold(min_severity.value)}")
        if custom_exclusions:
            print(f"[*] Custom exclusions:  {', '.join(sorted(custom_exclusions))}")
        if custom_extensions:
            print(f"[*] Target extensions:  {', '.join(sorted(custom_extensions))}")
        print()

    # Perform scan
    try:
        findings, stats = scanner.scan_targets(args.targets)
    except Exception as ex:
        print(c.red(f"Fatal scanning error: {ex}"), file=sys.stderr)
        return 2

    # Report output handling
    output_path = Path(args.output).resolve() if args.output else None
    chosen_format = args.format.lower() if args.format else None

    # Auto-detect format from output extension if not explicitly given
    if output_path and not chosen_format:
        ext = output_path.suffix.lower()
        if ext == ".html":
            chosen_format = "html"
        elif ext == ".json":
            chosen_format = "json"
        elif ext in {".txt", ".log"}:
            chosen_format = "txt"
        else:
            chosen_format = "txt"

    if not chosen_format:
        chosen_format = "table"

    # Save to file if output is specified
    if output_path:
        try:
            if chosen_format == "html":
                save_html_report(findings, stats, output_path, force=args.force)
            elif chosen_format == "json":
                save_json_report(findings, stats, output_path, force=args.force)
            else:
                save_txt_report(findings, stats, output_path, force=args.force)

            if not args.quiet:
                print(c.green(f"\n[+] Security report saved successfully to: {output_path}"))
        except FileExistsError as ex:
            print(c.red(f"\n[-] Error: {ex}"), file=sys.stderr)
            return 2
        except Exception as ex:
            print(c.red(f"\n[-] Error saving report: {ex}"), file=sys.stderr)
            return 2

    # Direct console output when not saving HTML or when JSON format requested
    if chosen_format == "json" and not output_path:
        print(generate_json_report(findings, stats))
        return 1 if stats.total_findings > 0 else 0

    if chosen_format == "txt" and not output_path:
        print(generate_txt_report(findings, stats))
        return 1 if stats.total_findings > 0 else 0

    # Default Table / Terminal Display
    if not args.quiet:
        print(f"{c.bold('=' * 78)}")
        print(f"  {c.bold('SCAN AUDIT SUMMARY')}")
        print(f"{c.bold('=' * 78)}")
        print(f"  Files Scanned:    {stats.total_files_scanned}")
        print(f"  Files Skipped:    {stats.total_files_skipped}")
        print(f"  Scan Duration:    {stats.duration_seconds}s")
        print(f"{'-' * 78}")
        print(f"  CRITICAL:         {c.magenta(str(stats.critical_count))}")
        print(f"  HIGH:             {c.red(str(stats.high_count))}")
        print(f"  MEDIUM:           {c.yellow(str(stats.medium_count))}")
        print(f"  LOW:              {c.blue(str(stats.low_count))}")
        print(f"{'-' * 78}")
        print(f"  TOTAL FINDINGS:   {c.bold(str(stats.total_findings))}")
        print(f"{c.bold('=' * 78)}\n")

        if findings:
            print(c.bold("POTENTIAL EXPOSED SECRETS IDENTIFIED:\n"))
            for idx, f in enumerate(findings, start=1):
                sev_color = {
                    Severity.CRITICAL: c.magenta,
                    Severity.HIGH: c.red,
                    Severity.MEDIUM: c.yellow,
                    Severity.LOW: c.blue,
                }.get(f.severity, c.white)

                print(
                    f"[{idx:03d}] {sev_color('[' + f.severity.value + ']')} "
                    f"{c.cyan(f.rule_id)} - {f.rule_name} ({f.category})"
                )
                print(f"      File:     {f.file_path}:{c.bold(str(f.line_number))}")
                print(f"      Masked:   {c.yellow(f.masked_secret)}")
                print(f"      Snippet:  {c.dim(f.masked_line)}")
                print(f"      Advice:   {f.remediation}\n")

            print(c.yellow("[!] Notice: Findings require manual verification before revoking active keys."))
        else:
            print(c.green("[+] Clean scan: No exposed secrets detected in targeted files."))

    # Return exit code: 1 if secrets found, 0 if clean
    return 1 if stats.total_findings > 0 else 0


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="secretsentry",
        description="SecretSentry - Lightweight, Offline Source Code Secret Scanner",
        epilog="Zero-Cost, Privacy-Preserving Security Utility. Operates 100% locally.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"SecretSentry {VERSION}",
        help="Show program's version number and exit.",
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Subcommand to execute")

    # scan subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan files or directories for secrets")
    scan_parser.add_argument(
        "targets",
        nargs="+",
        help="One or more file or directory paths to scan",
    )
    scan_parser.add_argument(
        "--severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "low", "medium", "high", "critical"],
        default=None,
        help="Filter findings by minimum severity (LOW, MEDIUM, HIGH, CRITICAL)",
    )
    scan_parser.add_argument(
        "--format",
        choices=["table", "json", "txt", "html"],
        default=None,
        help="Output format (table, json, txt, html)",
    )
    scan_parser.add_argument(
        "-o", "--output",
        default=None,
        help="Path to save report file (.html, .json, .txt)",
    )
    scan_parser.add_argument(
        "--exclude",
        default=None,
        help="Comma-separated folder names or patterns to exclude",
    )
    scan_parser.add_argument(
        "--extensions",
        default=None,
        help="Comma-separated file extensions to include (e.g. .py,.js,.env)",
    )
    scan_parser.add_argument(
        "--max-size",
        type=float,
        default=10.0,
        help="Maximum file size to scan in megabytes (default: 10.0 MB)",
    )
    scan_parser.add_argument(
        "-f", "--force",
        action="store_true",
        help="Overwrite existing output report file without prompting",
    )
    scan_parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress banner and non-essential progress output",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in terminal",
    )

    # list-rules subcommand
    rules_parser = subparsers.add_parser("list-rules", help="List all registered secret detection rules")
    rules_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in terminal",
    )

    return parser


def main() -> None:
    """Main CLI execution entrypoint."""
    # Determine color support
    ansi_supported = enable_windows_ansi() and sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    parser = build_parser()

    # If no arguments provided, show help
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    # Honor --no-color flag
    color_enabled = ansi_supported and not getattr(args, "no_color", False)
    c = Colorizer(enabled=color_enabled)

    if args.subcommand == "list-rules":
        sys.exit(cmd_list_rules(args, c))
    elif args.subcommand == "scan":
        sys.exit(cmd_scan(args, c))
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
