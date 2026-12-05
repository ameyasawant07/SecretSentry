"""
SecretSentry - Severity Classification Module
Defines vulnerability severity levels and categorization for detected secrets.
"""

from enum import Enum
from typing import Dict, Any


class Severity(Enum):
    """Enumeration of vulnerability severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def level(self) -> int:
        """Numeric rank for severity comparison."""
        mapping = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return mapping[self]

    def __ge__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.level >= other.level

    def __gt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.level > other.level

    def __le__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.level <= other.level

    def __lt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.level < other.level

    @classmethod
    def from_string(cls, name: str) -> "Severity":
        """Convert a case-insensitive string to a Severity enum member."""
        clean = name.strip().upper()
        for member in cls:
            if member.value == clean:
                return member
        raise ValueError(
            f"Invalid severity level '{name}'. Valid options: {[m.value for m in cls]}"
        )

    @property
    def color_ansi(self) -> str:
        """ANSI escape code for terminal rendering."""
        colors = {
            Severity.LOW: "\033[94m",       # Bright Blue
            Severity.MEDIUM: "\033[93m",    # Bright Yellow
            Severity.HIGH: "\033[91m",      # Bright Red
            Severity.CRITICAL: "\033[95m",  # Bright Magenta/Purple bold
        }
        return colors.get(self, "\033[0m")

    @property
    def badge_css(self) -> str:
        """CSS class name for HTML reports."""
        return f"badge-{self.value.lower()}"

    @property
    def description(self) -> str:
        """Human-readable explanation of the severity tier."""
        descriptions = {
            Severity.CRITICAL: (
                "Private cryptographic keys or master credentials that allow complete "
                "system compromise or broad unauthorized administrative access."
            ),
            Severity.HIGH: (
                "Cloud infrastructure credentials, active service tokens, or database "
                "passwords capable of direct data exfiltration or resource tampering."
            ),
            Severity.MEDIUM: (
                "Generic API keys, hardcoded application passwords, or client secrets "
                "that may grant intermediate service access or elevate privileges."
            ),
            Severity.LOW: (
                "Suspicious credential-like tokens, bearer strings, or high-entropy "
                "assignments that require manual verification by a security engineer."
            ),
        }
        return descriptions.get(self, "")
