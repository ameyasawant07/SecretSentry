"""
SecretSentry - Secret Detection Patterns and Rules
Defines detection patterns, rules, remediation advice, and categories.
"""

import re
from dataclasses import dataclass
from typing import List, Optional
from scanner.severity import Severity


@dataclass
class Rule:
    """Definition of a secret detection rule."""
    rule_id: str
    name: str
    category: str
    severity: Severity
    pattern: re.Pattern
    description: str
    remediation: str
    secret_group: int = 0
    multiline: bool = False
    min_entropy: Optional[float] = None


# Compilation helper
def _compile(pattern_str: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern_str, flags)


ALL_RULES: List[Rule] = [
    # =========================================================================
    # 1. CLOUD PROVIDER CREDENTIALS
    # =========================================================================
    Rule(
        rule_id="SEC-AWS-001",
        name="AWS Access Key ID",
        category="Cloud Infrastructure",
        severity=Severity.HIGH,
        pattern=_compile(r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"),
        description="Detected an Amazon Web Services (AWS) 20-character Access Key ID identifier.",
        remediation=(
            "Immediately rotate the AWS access key in AWS IAM Console. Never hardcode credentials; "
            "use AWS Secrets Manager, IAM Roles, or environment variables."
        ),
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-AWS-002",
        name="AWS Secret Access Key",
        category="Cloud Infrastructure",
        severity=Severity.CRITICAL,
        pattern=_compile(
            r"(?i)\b(?:aws_secret_access_key|aws_secret_key|aws_secret|secret_access_key)\b\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{30,60})[\"']?",
            re.MULTILINE
        ),
        description="Detected an AWS Secret Access Key, granting full API authentication alongside an Access Key ID.",
        remediation=(
            "Revoke this secret access key immediately via the AWS IAM Console. Audit AWS CloudTrail "
            "logs for unauthorized API activity."
        ),
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-GCP-001",
        name="Google Cloud API Key",
        category="Cloud Infrastructure",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(AIza[0-9A-Za-z_-]{34,45})\b"),
        description="Detected a Google Cloud Platform API Key.",
        remediation=(
            "Restrict or regenerate this key in the Google Cloud Console. Set API and HTTP referrer restrictions, "
            "and store keys in Google Secret Manager or secure environment variables."
        ),
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-GCP-002",
        name="Google OAuth Client Secret",
        category="Cloud Infrastructure",
        severity=Severity.HIGH,
        pattern=_compile(
            r"(?i)\b(?:google_client_secret|gcp_client_secret|google_secret)\b\s*[:=]\s*[\"']?([a-zA-Z0-9_-]{24,40})[\"']?"
        ),
        description="Detected a Google OAuth 2.0 client secret.",
        remediation="Rotate client secret in Google Cloud Console Credentials tab and inject via secret manager.",
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-AZR-001",
        name="Azure Shared Access Signature (SAS) Token",
        category="Cloud Infrastructure",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(sv=[0-9]{4}-[0-9]{2}-[0-9]{2}&[^\s\"']{20,})\b"),
        description="Detected an Azure Storage Shared Access Signature (SAS) token.",
        remediation="Revoke the SAS token or regenerate the underlying storage account keys in Azure Portal.",
        secret_group=1,
    ),

    # =========================================================================
    # 2. SOURCE CONTROL & COLLABORATION TOKENS
    # =========================================================================
    Rule(
        rule_id="SEC-GIT-001",
        name="GitHub Personal Access Token",
        category="Source Control",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,255})\b"),
        description="Detected a classic GitHub Personal Access, User, or OAuth token.",
        remediation="Revoke the token immediately at https://github.com/settings/tokens and generate a scoped token.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-GIT-002",
        name="GitHub Fine-Grained Personal Access Token",
        category="Source Control",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(github_pat_[A-Za-z0-9_]{20,35}_[A-Za-z0-9_]{40,90})\b"),
        description="Detected a modern GitHub Fine-Grained Personal Access Token.",
        remediation="Revoke this token immediately via GitHub Developer Settings -> Fine-grained tokens.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-GLB-001",
        name="GitLab Personal Access Token",
        category="Source Control",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(glpat-[a-zA-Z0-9_-]{20,40})\b"),
        description="Detected a GitLab Personal Access Token.",
        remediation="Revoke this access token in GitLab User Settings -> Access Tokens.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-SLK-001",
        name="Slack API Token",
        category="Collaboration",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9_-]*)\b"),
        description="Detected a Slack Bot, User, or Workspace Access Token.",
        remediation="Revoke the token via Slack App Management and rotate application credentials.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-SLK-002",
        name="Slack Webhook URL",
        category="Collaboration",
        severity=Severity.MEDIUM,
        pattern=_compile(r"(https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+)"),
        description="Detected an incoming Slack Webhook URL that allows message posting to internal channels.",
        remediation="Revoke and delete the webhook integration from the Slack App Directory.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-DSC-001",
        name="Discord Bot Token",
        category="Collaboration",
        severity=Severity.HIGH,
        pattern=_compile(r"\b([MN][A-Za-z\d]{23,26}\.[A-Za-z\d\-_]{6}\.[A-Za-z\d\-_]{27,38})\b"),
        description="Detected a Discord Bot Authentication Token.",
        remediation="Regenerate the bot token in Discord Developer Portal -> Bot -> Reset Token.",
        secret_group=1,
    ),

    # =========================================================================
    # 3. CRYPTOGRAPHIC KEYS & CERTIFICATES
    # =========================================================================
    Rule(
        rule_id="SEC-KEY-001",
        name="RSA Private Key",
        category="Cryptography",
        severity=Severity.CRITICAL,
        pattern=_compile(r"-----BEGIN RSA PRIVATE KEY-----[\s\S]+?-----END RSA PRIVATE KEY-----"),
        description="Detected an unencrypted PEM-encoded RSA Private Key.",
        remediation="Revoke and replace this key pair immediately. Remove the key file from git history.",
        secret_group=0,
        multiline=True,
    ),
    Rule(
        rule_id="SEC-KEY-002",
        name="SSH / OpenSSH Private Key",
        category="Cryptography",
        severity=Severity.CRITICAL,
        pattern=_compile(r"-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]+?-----END OPENSSH PRIVATE KEY-----"),
        description="Detected an OpenSSH Private Key used for server and infrastructure access.",
        remediation="Remove the public key from authorized_keys across servers and generate a new key pair.",
        secret_group=0,
        multiline=True,
    ),
    Rule(
        rule_id="SEC-KEY-003",
        name="Elliptic Curve (EC) Private Key",
        category="Cryptography",
        severity=Severity.CRITICAL,
        pattern=_compile(r"-----BEGIN EC PRIVATE KEY-----[\s\S]+?-----END EC PRIVATE KEY-----"),
        description="Detected an Elliptic Curve (EC) Private Key.",
        remediation="Rotate this private key and update corresponding public keys in dependent services.",
        secret_group=0,
        multiline=True,
    ),
    Rule(
        rule_id="SEC-KEY-004",
        name="PGP Private Key Block",
        category="Cryptography",
        severity=Severity.CRITICAL,
        pattern=_compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]+?-----END PGP PRIVATE KEY BLOCK-----"),
        description="Detected a Pretty Good Privacy (PGP) Private Key Block.",
        remediation="Publish a key revocation certificate on keyservers and generate a new PGP key pair.",
        secret_group=0,
        multiline=True,
    ),
    Rule(
        rule_id="SEC-KEY-005",
        name="Generic Private Key",
        category="Cryptography",
        severity=Severity.CRITICAL,
        pattern=_compile(r"-----BEGIN (?:DSA|ENCRYPTED|PRIVATE)?\s*PRIVATE KEY-----[\s\S]+?-----END (?:DSA|ENCRYPTED|PRIVATE)?\s*PRIVATE KEY-----"),
        description="Detected a generic PEM-formatted Private Cryptographic Key.",
        remediation="Identify the associated service, revoke this key immediately, and migrate to vault storage.",
        secret_group=0,
        multiline=True,
    ),

    # =========================================================================
    # 4. DATABASE CREDENTIALS & CONNECTION STRINGS
    # =========================================================================
    Rule(
        rule_id="SEC-DBS-001",
        name="MongoDB Connection URI with Credentials",
        category="Database",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(mongodb(?:\+srv)?:\/\/[^\s\"']+:[^\s\"']+@[^\s\"']+)\b"),
        description="Detected a MongoDB database connection string with embedded credentials.",
        remediation="Extract credentials to environment variables and restrict network access with firewall/VPC.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-DBS-002",
        name="PostgreSQL Connection URI with Credentials",
        category="Database",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(postgres(?:ql)?:\/\/[^\s\"']+:[^\s\"']+@[^\s\"']+)\b"),
        description="Detected a PostgreSQL connection URI containing plaintext user and password.",
        remediation="Rotate the database user password in PostgreSQL and inject connection string via secret manager.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-DBS-003",
        name="MySQL Connection URI with Credentials",
        category="Database",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(mysql:\/\/[^\s\"']+:[^\s\"']+@[^\s\"']+)\b"),
        description="Detected a MySQL connection URI containing plaintext user and password.",
        remediation="Rotate the MySQL password and inject credentials via environment variables.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-DBS-004",
        name="Hardcoded Database Password",
        category="Database",
        severity=Severity.HIGH,
        pattern=_compile(
            r"(?i)\b(?:db_password|database_password|db_pass|db_pwd|mysql_pwd|postgres_password|pgpassword)\b\s*[:=]\s*[\"']([^\"'\r\n\t ]{6,})[\"']"
        ),
        description="Detected hardcoded database password assignment.",
        remediation="Rotate the database password immediately and load credentials at runtime from a secure vault.",
        secret_group=1,
        min_entropy=2.5,
    ),

    # =========================================================================
    # 5. PAYMENT & COMMUNICATION GATEWAYS
    # =========================================================================
    Rule(
        rule_id="SEC-STP-001",
        name="Stripe Live Secret Key",
        category="Payment Gateway",
        severity=Severity.HIGH,
        pattern=_compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b"),
        description="Detected an active Stripe Live Secret or Restricted API Key.",
        remediation="Roll this API key immediately in the Stripe Dashboard -> Developers -> API keys.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-STP-002",
        name="Stripe Test Secret Key",
        category="Payment Gateway",
        severity=Severity.LOW,
        pattern=_compile(r"\b((?:sk|rk)_test_[0-9a-zA-Z]{24,99})\b"),
        description="Detected a Stripe Test API Key.",
        remediation="While this is a test key, avoid committing it to public repositories; load via environment.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-SND-001",
        name="SendGrid API Key",
        category="Email Service",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43})\b"),
        description="Detected a SendGrid Email Delivery API Key.",
        remediation="Revoke this key in SendGrid Settings -> API Keys and rotate.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-TWL-001",
        name="Twilio API Secret / Token",
        category="Communications",
        severity=Severity.HIGH,
        pattern=_compile(
            r"(?i)\b(?:twilio_auth_token|twilio_token|twilio_secret)\b\s*[:=]\s*[\"']?([a-f0-9]{32})[\"']?"
        ),
        description="Detected a Twilio Authentication Token.",
        remediation="Regenerate the Auth Token in Twilio Console and update deployment environment.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-NPM-001",
        name="NPM Access Token",
        category="Package Manager",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(npm_[a-zA-Z0-9]{36})\b"),
        description="Detected an NPM registry publish token.",
        remediation="Revoke the token at https://www.npmjs.com/settings/tokens to prevent malicious package publishing.",
        secret_group=1,
    ),

    # =========================================================================
    # 6. GENERIC CREDENTIALS & TOKENS
    # =========================================================================
    Rule(
        rule_id="SEC-JWT-001",
        name="JSON Web Token (JWT)",
        category="Authentication",
        severity=Severity.HIGH,
        pattern=_compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-\.\+\/=]{10,})\b"),
        description="Detected a JSON Web Token (JWT) containing encoded claims and signature.",
        remediation="Revoke the session or invalidate signing key if this contains production claims.",
        secret_group=1,
    ),
    Rule(
        rule_id="SEC-GEN-001",
        name="Hardcoded Plaintext Password",
        category="General Credential",
        severity=Severity.MEDIUM,
        pattern=_compile(
            r"(?i)\b(?:password|passwd|pwd|admin_password|root_password|user_password|secret_password)\b\s*[:=]\s*[\"']([^\"'\r\n\t ]{6,})[\"']"
        ),
        description="Detected variable assignment containing a potential hardcoded password.",
        remediation="Remove hardcoded passwords from source code and load via environment variables or secret store.",
        secret_group=1,
        min_entropy=2.5,
    ),
    Rule(
        rule_id="SEC-GEN-002",
        name="Generic API Key Assignment",
        category="General Credential",
        severity=Severity.MEDIUM,
        pattern=_compile(
            r"(?i)\b(?:api_key|apikey|api-key|x-api-key|api_secret)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-]{16,80})[\"']"
        ),
        description="Detected generic API key assignment.",
        remediation="Ensure API keys are loaded dynamically from environment variables or vault services.",
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-GEN-003",
        name="Generic Client Secret Assignment",
        category="General Credential",
        severity=Severity.MEDIUM,
        pattern=_compile(
            r"(?i)\b(?:client_secret|clientsecret|app_secret|appsecret|consumer_secret)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-]{16,80})[\"']"
        ),
        description="Detected client or application secret assignment.",
        remediation="Rotate client secrets in OAuth / provider dashboard and store securely outside version control.",
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-GEN-004",
        name="Authentication / Bearer Token",
        category="Authentication",
        severity=Severity.HIGH,
        pattern=_compile(
            r"(?i)\b(?:auth_token|authtoken|access_token|accesstoken|bearer_token|session_token)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-\.]{16,128})[\"']"
        ),
        description="Detected an authentication or bearer token assignment.",
        remediation="Invalidate the active token session and retrieve dynamically using token exchange flows.",
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-GEN-005",
        name="Generic Secret Key Assignment",
        category="General Credential",
        severity=Severity.HIGH,
        pattern=_compile(
            r"(?i)\b(?:secret_key|secretkey|encryption_key|master_key|private_token)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-\.]{16,80})[\"']"
        ),
        description="Detected variable assignment to a secret or master encryption key.",
        remediation="Rotate the master or encryption key, and store keys in a hardware security module (HSM) or KMS.",
        secret_group=1,
        min_entropy=3.0,
    ),
    Rule(
        rule_id="SEC-SUS-001",
        name="Suspicious High-Entropy String",
        category="Suspicious Pattern",
        severity=Severity.LOW,
        pattern=_compile(
            r"(?i)\b(?:token|secret|credential|key)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-\/+=]{20,80})[\"']"
        ),
        description="Detected suspicious high-entropy string assigned to a credential-related variable name.",
        remediation="Manually verify if this token represents an active sensitive secret; replace if necessary.",
        secret_group=1,
        min_entropy=3.5,
    ),
]


def get_rule_by_id(rule_id: str) -> Optional[Rule]:
    """Retrieve a rule definition by its unique identifier."""
    for rule in ALL_RULES:
        if rule.rule_id.lower() == rule_id.lower():
            return rule
    return None
