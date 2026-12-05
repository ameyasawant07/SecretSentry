"""
SecretSentry - Secret Detection Engine
Orchestrates pattern matching, false-positive reduction, masking, and finding construction.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional, Set

from scanner.severity import Severity
from scanner.patterns import ALL_RULES, Rule
from scanner.exclusions import is_placeholder_or_dummy


@dataclass
class Finding:
    """Represents an identified potential exposed secret."""
    category: str
    severity: Severity
    file_path: str
    file_name: str
    line_number: int
    rule_id: str
    rule_name: str
    masked_secret: str
    line_content: str
    masked_line: str
    explanation: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding into a serializable dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


def calculate_shannon_entropy(data: str) -> float:
    """
    Calculate the Shannon entropy of a string to evaluate randomness/complexity.
    Higher entropy indicates random keys, hashes, or high-randomness passwords.
    """
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def mask_secret(secret: str) -> str:
    """
    Safely mask a secret credential for logs, terminal display, and reports.
    Never exposes complete secrets.
    """
    clean = secret.strip()
    length = len(clean)

    # For multiline keys (e.g. PEM blocks), mask the inner payload
    if "-----BEGIN" in clean:
        lines = clean.splitlines()
        first_line = lines[0] if lines else "-----BEGIN PRIVATE KEY-----"
        last_line = lines[-1] if len(lines) > 1 else "-----END PRIVATE KEY-----"
        return f"{first_line}\n  [*** REDACTED PRIVATE KEY CONTENT ({length} bytes) ***]\n{last_line}"

    if length <= 4:
        return "*" * max(length, 4)
    if length <= 8:
        return f"{clean[0]}{'*' * (length - 2)}{clean[-1]}"
    if length <= 16:
        return f"{clean[:2]}{'*' * (length - 4)}{clean[-2:]}"

    # For longer tokens, preserve up to 4 prefix/suffix chars, mask the rest
    mask_width = min(max(length - 8, 8), 24)
    return f"{clean[:4]}{'*' * mask_width}{clean[-4:]}"


def mask_line_content(line: str, raw_secret: str, masked_val: str) -> str:
    """
    Replace raw secret occurrences in line text with masked representation.
    """
    if not line:
        return ""
    if raw_secret in line:
        return line.replace(raw_secret, masked_val)
    return line


class DetectionEngine:
    """
    Modular secret detection engine using regex patterns, contextual heuristics,
    Shannon entropy analysis, and false positive reduction.
    """

    def __init__(self, rules: Optional[List[Rule]] = None):
        all_r = rules if rules is not None else ALL_RULES
        # Prioritize specific rules before generic / fallback rules
        def _rule_sort_key(r: Rule) -> int:
            if r.rule_id.startswith(("SEC-GEN-", "SEC-SUS-")):
                return 1
            return 0
        self.rules = sorted(all_r, key=_rule_sort_key)

    def scan_content(self, content: str, file_path: str, file_name: str) -> List[Finding]:
        """
        Scan text content for secrets against all registered rules.
        Handles both line-by-line checks and multiline cryptographic blocks.
        """
        findings: List[Finding] = []
        seen_keys: Set[str] = set()
        matched_line_secrets: Set[str] = set()

        if not content:
            return findings

        # 1. Multi-line rules (e.g. PEM private keys)
        multiline_rules = [r for r in self.rules if r.multiline]
        for rule in multiline_rules:
            for match in rule.pattern.finditer(content):
                raw_match = match.group(rule.secret_group).strip()
                if not raw_match:
                    continue

                start_char_index = match.start()
                line_number = content[:start_char_index].count("\n") + 1

                masked = mask_secret(raw_match)
                dedup_key = f"{file_path}:{line_number}:{rule.rule_id}"
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                first_line = raw_match.splitlines()[0] if raw_match.splitlines() else "PRIVATE KEY"

                finding = Finding(
                    category=rule.category,
                    severity=rule.severity,
                    file_path=file_path,
                    file_name=file_name,
                    line_number=line_number,
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    masked_secret=masked,
                    line_content=first_line,
                    masked_line=first_line,
                    explanation=rule.description,
                    remediation=rule.remediation,
                )
                findings.append(finding)

        # 2. Line-by-line scanning for single-line patterns
        lines = content.splitlines()
        singleline_rules = [r for r in self.rules if not r.multiline]

        for line_idx, line in enumerate(lines, start=1):
            stripped_line = line.strip()

            if not stripped_line:
                continue
            if stripped_line.startswith(("import ", "from ")) and not ("=" in stripped_line or ":" in stripped_line):
                continue

            for rule in singleline_rules:
                for match in rule.pattern.finditer(line):
                    try:
                        raw_secret = match.group(rule.secret_group)
                    except IndexError:
                        raw_secret = match.group(0)

                    if not raw_secret:
                        continue

                    raw_secret = raw_secret.strip("\"'`;,()[]{} \t")

                    # False positive heuristics
                    if is_placeholder_or_dummy(raw_secret):
                        continue

                    # If this is a generic rule and a specific rule already matched on this line, skip
                    line_secret_key = f"{line_idx}:{raw_secret}"
                    if rule.rule_id.startswith(("SEC-GEN-", "SEC-SUS-")) and line_secret_key in matched_line_secrets:
                        continue

                    # Entropy validation if configured for this rule
                    if rule.min_entropy is not None:
                        entropy = calculate_shannon_entropy(raw_secret)
                        if entropy < rule.min_entropy:
                            continue

                    masked = mask_secret(raw_secret)
                    dedup_key = f"{file_path}:{line_idx}:{rule.rule_id}:{masked}"
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    if not rule.rule_id.startswith(("SEC-GEN-", "SEC-SUS-")):
                        matched_line_secrets.add(line_secret_key)

                    masked_line = mask_line_content(stripped_line, raw_secret, masked)

                    finding = Finding(
                        category=rule.category,
                        severity=rule.severity,
                        file_path=file_path,
                        file_name=file_name,
                        line_number=line_idx,
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        masked_secret=masked,
                        line_content=stripped_line,
                        masked_line=masked_line,
                        explanation=rule.description,
                        remediation=rule.remediation,
                    )
                    findings.append(finding)

        # Sort findings by severity level descending (CRITICAL -> HIGH -> MEDIUM -> LOW)
        findings.sort(key=lambda f: f.severity.level, reverse=True)
        return findings
