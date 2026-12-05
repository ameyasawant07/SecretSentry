"""
Unit tests for SecretSentry severity classification and filtering.
"""

import unittest
from scanner.severity import Severity


class TestSeverity(unittest.TestCase):
    def test_severity_ordering(self):
        self.assertTrue(Severity.CRITICAL > Severity.HIGH)
        self.assertTrue(Severity.HIGH > Severity.MEDIUM)
        self.assertTrue(Severity.MEDIUM > Severity.LOW)
        self.assertTrue(Severity.LOW < Severity.CRITICAL)
        self.assertTrue(Severity.HIGH >= Severity.HIGH)
        self.assertTrue(Severity.MEDIUM <= Severity.MEDIUM)

    def test_from_string(self):
        self.assertEqual(Severity.from_string("CRITICAL"), Severity.CRITICAL)
        self.assertEqual(Severity.from_string("critical"), Severity.CRITICAL)
        self.assertEqual(Severity.from_string("high"), Severity.HIGH)
        self.assertEqual(Severity.from_string("MEDIUM"), Severity.MEDIUM)
        self.assertEqual(Severity.from_string("low"), Severity.LOW)

    def test_invalid_from_string(self):
        with self.assertRaises(ValueError):
            Severity.from_string("UNKNOWN")

    def test_severity_attributes(self):
        self.assertIn("\033[", Severity.CRITICAL.color_ansi)
        self.assertEqual(Severity.CRITICAL.badge_css, "badge-critical")
        self.assertTrue(len(Severity.CRITICAL.description) > 10)


if __name__ == "__main__":
    unittest.main()
