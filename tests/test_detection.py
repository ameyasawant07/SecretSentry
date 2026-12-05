"""
Unit tests for SecretSentry detection engine, rules, and false positive reduction.
"""

import unittest
from scanner.severity import Severity
from scanner.patterns import ALL_RULES, get_rule_by_id
from scanner.detection_engine import (
    DetectionEngine,
    calculate_shannon_entropy,
    mask_secret,
)
from scanner.exclusions import is_placeholder_or_dummy


class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine()

    def test_aws_access_key_detection(self):
        content = 'aws_key = "AKIAIOSFODNN7EXAMPLE"'
        findings = self.engine.scan_content(content, "test.py", "test.py")
        self.assertTrue(any(f.rule_id == "SEC-AWS-001" for f in findings))
        match = next(f for f in findings if f.rule_id == "SEC-AWS-001")
        self.assertEqual(match.severity, Severity.HIGH)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", match.masked_secret)

    def test_aws_secret_key_detection(self):
        content = 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        findings = self.engine.scan_content(content, "test.py", "test.py")
        self.assertTrue(any(f.rule_id == "SEC-AWS-002" for f in findings))
        match = next(f for f in findings if f.rule_id == "SEC-AWS-002")
        self.assertEqual(match.severity, Severity.CRITICAL)

    def test_google_api_key_detection(self):
        content = 'gcp_key = "AIzaSyD-1234567890abcdefghijklmnopqrst"'
        findings = self.engine.scan_content(content, "test.py", "test.py")
        self.assertTrue(any(f.rule_id == "SEC-GCP-001" for f in findings))
        match = next(f for f in findings if f.rule_id == "SEC-GCP-001")
        self.assertEqual(match.severity, Severity.HIGH)

    def test_github_classic_token_detection(self):
        content = 'github_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"'
        findings = self.engine.scan_content(content, "config.py", "config.py")
        self.assertTrue(any(f.rule_id == "SEC-GIT-001" for f in findings))

    def test_github_fine_grained_token_detection(self):
        content = 'token = "github_pat_11A1234567890abcdefghij_1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123"'
        findings = self.engine.scan_content(content, "auth.js", "auth.js")
        self.assertTrue(any(f.rule_id == "SEC-GIT-002" for f in findings))

    def test_gitlab_token_detection(self):
        content = 'gitlab_token = "glpat-abcdef12345678901234"'
        findings = self.engine.scan_content(content, "ci.yml", "ci.yml")
        self.assertTrue(any(f.rule_id == "SEC-GLB-001" for f in findings))

    def test_slack_token_detection(self):
        content = 'SLACK_BOT = "' + 'xoxb-' + '123456789012-123456789012-abcdefghijklmnopqrstuvwx"'
        findings = self.engine.scan_content(content, "bot.py", "bot.py")
        self.assertTrue(any(f.rule_id == "SEC-SLK-001" for f in findings))

    def test_slack_webhook_detection(self):
        content = 'webhook = "https://hooks.slack.com/' + 'services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"'
        findings = self.engine.scan_content(content, "notify.py", "notify.py")
        self.assertTrue(any(f.rule_id == "SEC-SLK-002" for f in findings))

    def test_discord_bot_token_detection(self):
        content = 'token = "' + 'NTE4MjQ1NzcwNTUzMDUzMjE0.' + 'Xw1a9A.' + '1234567890abcdefghijklmnopqrstu"'
        findings = self.engine.scan_content(content, "discord.js", "discord.js")
        self.assertTrue(any(f.rule_id == "SEC-DSC-001" for f in findings))

    def test_jwt_detection(self):
        content = 'auth = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"'
        findings = self.engine.scan_content(content, "session.py", "session.py")
        self.assertTrue(any(f.rule_id == "SEC-JWT-001" for f in findings))

    def test_rsa_private_key_detection(self):
        content = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA0Y1o2examplekeycontentfakepayloadnotreal12345678\n"
            "-----END RSA PRIVATE KEY-----"
        )
        findings = self.engine.scan_content(content, "id_rsa", "id_rsa")
        self.assertTrue(any(f.rule_id == "SEC-KEY-001" for f in findings))
        match = next(f for f in findings if f.rule_id == "SEC-KEY-001")
        self.assertEqual(match.severity, Severity.CRITICAL)

    def test_openssh_private_key_detection(self):
        content = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAACFwAAAAdzc2gtcn\n"
            "-----END OPENSSH PRIVATE KEY-----"
        )
        findings = self.engine.scan_content(content, "id_ed25519", "id_ed25519")
        self.assertTrue(any(f.rule_id == "SEC-KEY-002" for f in findings))

    def test_mongodb_connection_string(self):
        content = 'MONGO_URI = "mongodb+srv://admin_user:SuperSecretP@ss99@cluster0.abcde.mongodb.net/prod_db"'
        findings = self.engine.scan_content(content, ".env", ".env")
        self.assertTrue(any(f.rule_id == "SEC-DBS-001" for f in findings))

    def test_postgres_connection_string(self):
        content = 'DATABASE_URL="postgresql://dbuser:mypassword123@db.example.internal:5432/maindb"'
        findings = self.engine.scan_content(content, "config.py", "config.py")
        self.assertTrue(any(f.rule_id == "SEC-DBS-002" for f in findings))

    def test_mysql_connection_string(self):
        content = 'MYSQL_URL="mysql://root:secretPass99@127.0.0.1:3306/production"'
        findings = self.engine.scan_content(content, "db.js", "db.js")
        self.assertTrue(any(f.rule_id == "SEC-DBS-003" for f in findings))

    def test_database_password_assignment(self):
        content = 'db_password = "K8x#mP9$vL2!qR5@tY7"'
        findings = self.engine.scan_content(content, "database.py", "database.py")
        self.assertTrue(any(f.rule_id == "SEC-DBS-004" for f in findings))

    def test_hardcoded_password_assignment(self):
        content = 'admin_password = "P@ssw0rdSecure987!#"'
        findings = self.engine.scan_content(content, "user.py", "user.py")
        self.assertTrue(any(f.rule_id == "SEC-GEN-001" for f in findings))

    def test_stripe_live_key_detection(self):
        content = 'stripe.api_key = "' + 'sk_live_' + '51ABCDefgh1234567890abcdefghijklmnopqrstuvwxyz"'
        findings = self.engine.scan_content(content, "billing.py", "billing.py")
        self.assertTrue(any(f.rule_id == "SEC-STP-001" for f in findings))

    def test_sendgrid_key_detection(self):
        content = 'SENDGRID_KEY = "SG.abcdefghij1234567890ab.1234567890abcdefghijklmnopqrstuvwxyz1234567"'
        findings = self.engine.scan_content(content, "mail.py", "mail.py")
        self.assertTrue(any(f.rule_id == "SEC-SND-001" for f in findings))

    def test_placeholder_filtering(self):
        placeholders = [
            'api_key = "your_api_key_here"',
            'password = "dummy_password"',
            'secret = "YOUR-API-KEY"',
            'token = "EXAMPLE_TOKEN"',
            'key = "placeholder"',
            'auth = "changeme"',
            'pwd = "123456"',
            'pwd2 = "password"',
            'token = "${MY_SECRET_TOKEN}"',
            'token2 = "{{SECRET_VAR}}"',
            'token3 = "<your_token_here>"',
            'token4 = "[your_token_here]"',
            'token5 = "process.env.API_KEY"',
            'token6 = "os.environ.get(\'KEY\')"',
            'token7 = "xxxxxxxxxxxxxxxxxxxxxxxx"',
        ]
        for line in placeholders:
            findings = self.engine.scan_content(line, "app.py", "app.py")
            self.assertEqual(len(findings), 0, f"False positive detected for placeholder: {line}")

    def test_shannon_entropy(self):
        self.assertEqual(calculate_shannon_entropy(""), 0.0)
        self.assertEqual(calculate_shannon_entropy("aaaaaa"), 0.0)
        # Random alphanumeric string should have higher entropy
        entropy_high = calculate_shannon_entropy("k9#XmP8$vL2!qR5@")
        self.assertGreater(entropy_high, 3.0)

    def test_mask_secret(self):
        masked_short = mask_secret("abc")
        self.assertEqual(masked_short, "****")

        masked_med = mask_secret("secret123")
        self.assertTrue(masked_med.startswith("s"))
        self.assertTrue(masked_med.endswith("3"))
        self.assertNotIn("secret123", masked_med)

        masked_long = mask_secret("ghp_1234567890abcdefghijklmnopqrstuv")
        self.assertTrue(masked_long.startswith("ghp_"))
        self.assertTrue(masked_long.endswith("stuv"))
        self.assertIn("*", masked_long)
        self.assertNotIn("abcdefgh", masked_long)


if __name__ == "__main__":
    unittest.main()
