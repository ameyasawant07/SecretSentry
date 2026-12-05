# Changelog

All notable changes to the SecretSentry project are documented here.

## [1.0.0] - Initial Release

### Core Architecture
- Implemented 100% offline, zero-cost source code secret scanner powered exclusively by the Python standard library.
- Zero paid API, zero subscription, zero external pip dependency design.
- Built-in multi-platform support for Windows 10/11 and Linux environments.

### Detection Engine
- Developed modular regex-based pattern detection rules covering 27+ secret categories:
  - Cloud Providers: AWS Access Key ID, AWS Secret Access Key, Google Cloud API Keys, Google OAuth Client Secrets, Azure SAS Tokens.
  - Source Control & Collaboration: GitHub Classic & Fine-Grained Personal Access Tokens, GitLab Tokens, Slack Tokens, Slack Webhook URLs, Discord Bot Tokens.
  - Cryptographic Keys: RSA Private Keys, OpenSSH Keys, EC Keys, PGP Private Key Blocks, Generic Private Keys.
  - Databases: MongoDB URI, PostgreSQL URI, MySQL URI, Hardcoded Database Passwords.
  - Payment & Delivery: Stripe Live & Test Keys, SendGrid API Keys, Twilio Auth Tokens, NPM Registry Tokens.
  - General Credentials: JSON Web Tokens (JWT), Hardcoded Passwords, Generic API Keys, Client Secrets, Bearer/Session Tokens.
- Integrated Shannon entropy analysis for evaluating candidate token complexity.
- Contextual validation and false positive reduction for test values, templates, and placeholders.

### Severity Classification
- Four-tiered severity model:
  - `CRITICAL`: Unencrypted private keys, master database credentials, AWS secret keys.
  - `HIGH`: Cloud access keys, database URIs, GitHub/GitLab tokens, active live API keys.
  - `MEDIUM`: Generic API keys, hardcoded passwords, client secrets.
  - `LOW`: Suspicious high-entropy strings, test tokens for manual inspection.
- Filter scans by minimum severity threshold.

### Reporting
- Interactive, responsive, offline HTML Security Audit Dashboard with client-side filtering, severity summary cards, and XSS prevention.
- Machine-parseable JSON reports designed for CI/CD automation.
- Structured plain text (TXT) reports for terminal review and text logs.
- Safe report output handling preventing recursive report scanning and accidental overwrites without `--force`.

### Command Line Interface (CLI)
- Clean terminal output with ANSI color support (automatically configured on Windows and Unix).
- Subcommands: `scan` and `list-rules`.
- Configurable exclusions, extension filters, max file sizes, and severity filters.
- Meaningful exit codes for automated pipeline gating.

### Automated Testing
- Comprehensive automated test suite built with `unittest` testing pattern matching, false positive reduction, severity rules, filesystem traversal, report generation, and CLI commands.
