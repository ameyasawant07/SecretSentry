# 🛡️ SecretSentry — Code Secret Scanner

> **A Completely free, 100% offline security tool that scans your code to find accidentally exposed passwords, API keys, database credentials, and private tokens before you upload them to GitHub.**

---

## 📌 Table of Contents

1. [What is SecretSentry?](#-what-is-secretsentry)
2. [Why Do You Need This?](#-why-do-you-need-this)
3. [The Zero-Cost Guarantee (₹0 / $0)](#-the-zero-cost-guarantee-0--0)
4. [See It In Action: Complete Example](#-see-it-in-action-complete-example)
5. [Quick Start in 60 Seconds](#-quick-start-in-60-seconds)
6. [Command Cheat Sheet](#-command-cheat-sheet)
7. [Severity Levels Explained Simply](#-severity-levels-explained-simply)
8. [What Secrets Can It Detect?](#-what-secrets-can-it-detect)
9. [Smart False-Alarm Protection](#-smart-false-alarm-protection)
10. [Visual HTML Security Report](#-visual-html-security-report)
11. [Running the Automated Tests](#-running-the-automated-tests)
12. [How to Publish to GitHub for Free](#-how-to-publish-to-github-for-free)
13. [Project Structure](#-project-structure)
14. [Privacy & License](#-privacy--license)

---

## 🔍 What is SecretSentry?

When writing code, developers frequently connect to services like AWS, Google Cloud, GitHub, Stripe, Discord, and databases like MongoDB or PostgreSQL.

Often, developers accidentally leave real passwords or API keys inside their files (`app.py`, `.env`, `config.json`, `server.js`). If that code is pushed to a public GitHub repository, hackers with automated bots can discover and abuse those keys in under 60 seconds.

**SecretSentry** is your personal security guard. Before you commit or share your code, you run SecretSentry in your terminal. It reads through every file in your folder, detects any hidden or hardcoded credentials, masks them safely, and alerts you with clear instructions on how to fix them.

---

## 💡 Why Do You Need This?

- **Prevent Huge Cloud Bills:** Hackers who steal AWS or GCP keys can spin up expensive cryptocurrency miners on your account.
- **Protect Database Data:** Exposed database passwords allow anyone on the internet to read or delete your application data.
- **Save Time:** Catching secrets on your local machine takes less than 1 second, before you commit them to git history.
- **Peace of Mind:** Verify that your personal projects and repositories are safe to share publicly.

---

## 💰 The Zero-Cost Guarantee (₹0 / $0)

SecretSentry has a **100% zero-budget policy**:

- ❌ **No Paid APIs:** Does not use OpenAI, Claude, Gemini, or any paid AI models.
- ❌ **No Third-Party Python Packages:** Uses **only** Python's built-in standard library (`re`, `argparse`, `pathlib`, `json`, `html`, `unittest`).
- ❌ **No Internet Required:** Operates completely offline. Your code never leaves your computer.
- ❌ **No Subscriptions or Credit Cards:** Totally free forever.
- ❌ **No File Modification:** SecretSentry is strictly read-only; it will never edit or execute your code.

---

## 🚀 See It In Action: Complete Example

Here is a simple, real-world example of how SecretSentry works.

### Step 1: Imagine you have a file named `my_app.py`

```python
import os

# You wrote this in your code:
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_PAT = "ghp_1234567890abcdefghijklmnopqrstuvwx"

# You also have a normal placeholder:
SAMPLE_KEY = "your_api_key_here"

def start():
    print("Application is running...")
```

### Step 2: Run SecretSentry in your terminal

```bash
python secretsentry.py scan my_app.py
```

### Step 3: SecretSentry shows you this result:

```text
  ____                 _   ____             _
 / ___|  ___  ___ _ __| |_/ ___|  ___ _ __ | |_ _ __ _   _
 \___ \ / _ \/ __| '__| __\___ \ / _ \ '_ \| __| '__| | | |
  ___) |  __/ (__| |  | |_ ___) |  __/ | | | |_| |  | |_| |
 |____/ \___|\___|_|   \__|____/ \___|_| |_|\__|_|   \__, |
                                                     |___/
  SecretSentry v1.0.0 - Offline Code Secret Scanner (Zero-Cost Security)

[*] Initiating scan on: my_app.py
[*] Minimum severity:   LOW

==============================================================================
  SCAN AUDIT SUMMARY
==============================================================================
  Files Scanned:    1
  Files Skipped:    0
  Scan Duration:    0.0031s
------------------------------------------------------------------------------
  CRITICAL:         1
  HIGH:             2
  MEDIUM:           0
  LOW:              0
------------------------------------------------------------------------------
  TOTAL FINDINGS:   3
==============================================================================

POTENTIAL EXPOSED SECRETS IDENTIFIED:

[001] [CRITICAL] SEC-AWS-002 - AWS Secret Access Key (Cloud Infrastructure)
      File:     my_app.py:5
      Masked:   wJal************************EKEY
      Snippet:  AWS_SECRET = "wJal************************EKEY"
      Advice:   Revoke this secret access key immediately via the AWS IAM Console.

[002] [HIGH] SEC-AWS-001 - AWS Access Key ID (Cloud Infrastructure)
      File:     my_app.py:4
      Masked:   AKIA************MPLE
      Snippet:  AWS_KEY = "AKIA************MPLE"
      Advice:   Immediately rotate the AWS access key in AWS IAM Console.

[003] [HIGH] SEC-GIT-001 - GitHub Personal Access Token (Source Control)
      File:     my_app.py:6
      Masked:   ghp_************************uvwx
      Snippet:  GITHUB_PAT = "ghp_************************uvwx"
      Advice:   Revoke the token immediately at https://github.com/settings/tokens.

[!] Notice: Findings require manual verification before revoking active keys.
```

### What happened here?

1. SecretSentry instantly identified the **AWS Access Key ID**, the **AWS Secret Key**, and the **GitHub Token**.
2. It **safely masked** the secrets with asterisks (`*`) so no one looking at your screen can read them.
3. It **smartly ignored** `"your_api_key_here"` because it recognized it as an obvious dummy placeholder!

---

## ⚡ Quick Start in 60 Seconds

You only need **Python 3.8 or higher** installed.

### 1. Check Python version

```bash
python --version
```

### 2. Run a scan immediately

```bash
# Scan any folder or project
python secretsentry.py scan ./my_project

# Scan the included sample project to see it work
python secretsentry.py scan ./examples/sample_project
```

That's it! No `pip install` commands are needed.

---

## 📋 Command Cheat Sheet

| Task                                 | Command                                                           |
| ------------------------------------ | ----------------------------------------------------------------- |
| **View Help & Manual**               | `python secretsentry.py --help`                                   |
| **Check Tool Version**               | `python secretsentry.py --version`                                |
| **List All 32 Secret Rules**         | `python secretsentry.py list-rules`                               |
| **Scan an Entire Directory**         | `python secretsentry.py scan ./my_code`                           |
| **Scan a Single File**               | `python secretsentry.py scan ./app.py`                            |
| **Only Show Dangerous Secrets**      | `python secretsentry.py scan ./my_code --severity HIGH`           |
| **Generate a Visual HTML Dashboard** | `python secretsentry.py scan ./my_code --output report.html`      |
| **Generate a JSON Report**           | `python secretsentry.py scan ./my_code --output report.json`      |
| **Generate a Plain Text Report**     | `python secretsentry.py scan ./my_code --output report.txt`       |
| **Exclude Folders**                  | `python secretsentry.py scan ./my_code --exclude test_data,build` |
| **Scan Specific Extensions Only**    | `python secretsentry.py scan ./my_code --extensions .py,.js,.env` |
| **Run All 47 Automated Tests**       | `python -m unittest discover -s tests -v`                         |

---

## 🎯 Severity Levels Explained Simply

Every finding is labeled with one of 4 severity levels:

| Level        | Color               | What It Means                                                                  | Examples                                                                 |
| ------------ | ------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------ |
| **CRITICAL** | 🟣 Purple / Magenta | **Highest danger.** Anyone with this can take complete control of your system. | Unencrypted RSA/SSH private keys, AWS secret access keys                 |
| **HIGH**     | 🔴 Red              | **Direct risk.** Grants access to cloud accounts, databases, or code repos.    | AWS Access Keys, Google Cloud API Keys, GitHub Tokens, MongoDB passwords |
| **MEDIUM**   | 🟡 Yellow           | **Moderate risk.** Sensitive assignments that should not be public.            | Generic API keys, hardcoded passwords, client secrets                    |
| **LOW**      | 🔵 Blue             | **Suspicious pattern.** Requires a human to take a quick look.                 | Test tokens, suspicious high-randomness variables                        |

---

## 🔑 What Secrets Can It Detect?

SecretSentry includes **32 built-in detection rules** covering:

1. **Cloud Platforms:**
   - Amazon Web Services (AWS Access Key ID, AWS Secret Access Key)
   - Google Cloud Platform (Google API Keys, OAuth Client Secrets)
   - Microsoft Azure (Azure Storage Shared Access Signature tokens)

2. **Code Repositories & Packages:**
   - GitHub Personal Access Tokens (Classic `ghp_...` and Fine-Grained `github_pat_...`)
   - GitLab Personal Access Tokens (`glpat-...`)
   - NPM Registry Access Tokens (`npm_...`)

3. **Chat & Communication Bots:**
   - Discord Bot Authentication Tokens
   - Slack Bot, User, and Workspace Tokens (`xoxb-...`, `xoxp-...`)
   - Slack Incoming Webhook URLs

4. **Databases & Connections:**
   - MongoDB connection strings with usernames and passwords
   - PostgreSQL connection strings
   - MySQL connection strings
   - Hardcoded database passwords (`db_password = "..."`)

5. **Security & Cryptography:**
   - RSA Private Keys (`-----BEGIN RSA PRIVATE KEY-----`)
   - OpenSSH Private Keys (`-----BEGIN OPENSSH PRIVATE KEY-----`)
   - Elliptic Curve (EC) Private Keys
   - PGP Private Key Blocks

6. **Authentication & Payments:**
   - JSON Web Tokens (JWT)
   - Stripe Live Secret Keys (`sk_live_...`)
   - SendGrid Email API Keys
   - Twilio Authentication Tokens
   - Hardcoded application passwords

---

## 🧠 Smart False-Alarm Protection

Nobody likes a security tool that complains about fake or harmless text. SecretSentry uses **3 layers of intelligent filtering**:

1. **Placeholder Recognition:** Strings like `your_api_key_here`, `dummy_password`, `insert_token`, `example_key`, `changeme`, or `123456` are automatically ignored.
2. **Environment Variable Awareness:** Code that correctly reads secrets from your system (like `process.env.API_KEY`, `os.getenv("SECRET")`, or `${DB_PASS}`) is recognized as safe practice and skipped.
3. **Shannon Entropy (Randomness Check):** Real cryptographic keys are random strings of characters, while regular variable names are not. SecretSentry calculates mathematical randomness to filter out ordinary words.

---

## 📊 Visual HTML Security Report

When you run:

```bash
python secretsentry.py scan ./examples/sample_project --output report.html
```

SecretSentry creates a standalone HTML file (`report.html`).

### Why is this HTML report special?

- **100% Offline:** Contains pure, self-contained CSS and JavaScript. It does not load external fonts, libraries, or CDNs.
- **Interactive:** Includes clickable buttons to filter by severity (Critical, High, Medium, Low) and an instant search bar.
- **Safe:** All code snippets and file paths are escaped (`html.escape`) to prevent any security risks.
- **Print Friendly:** Looks great when printed or saved as a PDF report.

---

## 🧪 Running the Automated Tests

SecretSentry includes **47 automated unit and integration tests** verifying every rule, filter, and report format.

To run the test suite:

```bash
python -m unittest discover -s tests -v
```

You will see:

```text
test_aws_access_key_detection ... ok
test_github_classic_token_detection ... ok
test_google_api_key_detection ... ok
test_jwt_detection ... ok
test_rsa_private_key_detection ... ok
test_placeholder_filtering ... ok
test_html_report_generation_and_xss_safety ... ok
...
Ran 47 tests in 2.3s

OK (100% Passing)
```

---

## 🌐 How to Publish to GitHub for Free

You can publish SecretSentry to your own GitHub account for ₹0:

1. **Open your terminal in the SecretSentry folder:**

   ```bash
   cd SecretSentry
   git init
   git add .
   git commit -m "feat: Initial release of SecretSentry"
   ```

2. **Create a new repository on GitHub:**
   - Go to [github.com/new](https://github.com/new).
   - Name it `SecretSentry`.
   - Set it to **Public** (Free).
   - Click **Create repository**.

3. **Push your code:**
   ```bash
   git branch -M main
   git remote add origin https://github.com/<your-username>/SecretSentry.git
   git push -u origin main
   ```

---

## 📂 Project Structure

```text
SecretSentry/
├── secretsentry.py             # Main CLI entrypoint
├── requirements.txt            # Zero external dependencies
├── README.md                   # Complete guide and manual
├── LICENSE                     # MIT Open Source License
├── CHANGELOG.md                # Version 1.0.0 release log
├── .gitignore                  # Git exclusion rules
├── scanner/
│   ├── severity.py             # 4 severity tiers
│   ├── exclusions.py           # Ignore rules & placeholder heuristics
│   ├── patterns.py             # 32 secret detection patterns
│   ├── detection_engine.py     # Regex matcher & Shannon entropy
│   └── file_scanner.py         # Directory traversal & safety guards
├── reports/
│   ├── txt_report.py           # Plain-text ASCII reports
│   ├── json_report.py          # Structured JSON data
│   └── html_report.py          # Responsive HTML dashboard
├── tests/
│   ├── test_detection.py       # Pattern & placeholder tests
│   ├── test_scanner.py         # Traversal & exclusion tests
│   ├── test_severity.py        # Severity calculation tests
│   ├── test_reports.py         # HTML/JSON/TXT generator tests
│   └── test_cli.py             # Command line integration tests
└── examples/
    └── sample_project/         # Safe test files with mock credentials
```

---

## 🔒 Privacy & License

- **Privacy First:** SecretSentry is designed for strict offline environments. It makes **zero** outbound network requests.
- **License:** Open-source under the **[MIT License](LICENSE)**. Free for personal, educational, and commercial use.
