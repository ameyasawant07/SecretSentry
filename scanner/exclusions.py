"""
SecretSentry - Exclusions and False Positive Reduction Filters
Provides default exclusions, binary file detection, and placeholder heuristics.
"""

import os
import re
from pathlib import Path
from typing import Set, List, Optional


# Directories excluded by default from recursive file scanning
DEFAULT_EXCLUDED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "env",
    ".env_dir",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".idea",
    ".vscode",
    ".vs",
    ".tox",
    ".gradle",
    "target",
    "bin",
    "obj",
    ".eggs",
    "*.egg-info",
    ".next",
    ".nuxt",
    ".terraform",
    ".cache",
    ".svn",
    ".hg",
}

# Binary, media, and archive file extensions to ignore
DEFAULT_EXCLUDED_EXTENSIONS: Set[str] = {
    # Images & Media
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".bmp", ".tiff",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".flac", ".ogg",
    # Archives & Compressed
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".xz", ".iso", ".dmg",
    # Executables & Binaries
    ".exe", ".dll", ".so", ".dylib", ".bin", ".out", ".app", ".msi",
    # Compiled Code
    ".pyc", ".pyo", ".pyd", ".class", ".jar", ".war", ".ear", ".o", ".obj", ".a",
    # Fonts
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    # Documents
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    # Database storage files
    ".sqlite", ".sqlite3", ".db", ".mdb",
    # Lock files that frequently contain hash digests, not raw secrets
    ".lock", ".package-lock.json", ".yarn.lock", ".pnpm-lock.yaml",
}

# Supported file extensions for deep secret scanning
DEFAULT_SUPPORTED_EXTENSIONS: Set[str] = {
    ".py", ".java", ".js", ".ts", ".jsx", ".tsx", ".cpp", ".c", ".h", ".hpp",
    ".cs", ".php", ".html", ".htm", ".css", ".scss", ".sass", ".json", ".xml",
    ".yaml", ".yml", ".env", ".ini", ".cfg", ".conf", ".sql", ".sh", ".bash",
    ".bat", ".ps1", ".properties", ".toml", ".txt", ".md", ".rb", ".go",
    ".rs", ".kt", ".kts", ".swift", ".dart", ".r", ".lua", ".pl", ".groovy",
    ".pem", ".key", ".crt", ".cer",
}

# Names of files without standard extensions that must be scanned
SUPPORTED_EXTENSIONLESS_FILES: Set[str] = {
    "dockerfile", "makefile", "jenkinsfile", "gemfile", "vagrantfile",
    "procfile", "rakefile", ".env", ".env.local", ".env.development",
    ".env.test", ".env.staging", ".env.production",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}

# Placeholder / Dummy strings that indicate non-secret test or documentation code
COMMON_PLACEHOLDERS: Set[str] = {
    "your_api_key_here",
    "your_secret_key_here",
    "your_token_here",
    "your_password_here",
    "your-api-key",
    "your-token",
    "your-password",
    "your_key",
    "my_secret_key",
    "my_api_key",
    "my_password",
    "api_key_here",
    "secret_key_here",
    "token_here",
    "password_here",
    "enter_your_key",
    "insert_token_here",
    "placeholder",
    "placeholder_cache_pwd",
    "dummy",
    "dummy_key",
    "dummy_token",
    "dummy_password",
    "dummy_secret_key_123",
    "example",
    "example_key",
    "example_token",
    "example_password",
    "sample",
    "sample_key",
    "sample_token",
    "sample_password",
    "test",
    "test_key",
    "test_token",
    "test_password",
    "testing",
    "fake_key",
    "fake_token",
    "fake_secret",
    "changeme",
    "change_me",
    "replace_me",
    "replaceme",
    "todo",
    "fixme",
    "xxxx",
    "xxxxxx",
    "xxxxxxxx",
    "00000000",
    "123456",
    "12345678",
    "password",
    "password123",
    "admin123",
    "root123",
    "secret123",
    "qwerty",
    "none",
    "null",
    "undefined",
    "true",
    "false",
    "string",
    "secret",
}

# Regular expressions that flag dynamic references or templated variables
PLACEHOLDER_REGEXES: List[re.Pattern] = [
    re.compile(r"^\$\{.*\}$"),                        # Shell / JS template: ${VAR}
    re.compile(r"^\{\{.*\}\}$"),                      # Jinja / Handlebars: {{VAR}}
    re.compile(r"^%\{.*\}$"),                         # Ruby template: %{var}
    re.compile(r"^<[A-Za-z0-9_-]+>$"),               # Angle brackets: <YOUR_KEY>
    re.compile(r"^\[[A-Za-z0-9_\s-]+\]$"),            # Square brackets: [YOUR KEY]
    re.compile(r"^process\.env\.[A-Za-z0-9_]+$"),     # Node.js: process.env.KEY
    re.compile(r"^os\.(environ|getenv)\b"),           # Python: os.environ[...] or os.getenv(...)
    re.compile(r"^(System\.)?getenv\(", re.IGNORECASE), # Java / C: getenv(...)
    re.compile(r"^dotenv\(", re.IGNORECASE),          # dotenv()
    re.compile(r"^config\([\"'][a-zA-Z0-9_]+[\"']\)", re.IGNORECASE), # Laravel / PHP config('key')
    re.compile(r"^@string\/", re.IGNORECASE),         # Android resource: @string/api_key
    re.compile(r"^x{4,}$", re.IGNORECASE),            # xxxx...
    re.compile(r"^0{4,}$"),                           # 0000...
]


def is_excluded_directory(dir_name: str, custom_exclusions: Optional[Set[str]] = None) -> bool:
    """
    Check if a directory name matches the default or user-provided exclusion list.
    """
    name_lower = dir_name.lower().strip()
    if name_lower in DEFAULT_EXCLUDED_DIRS:
        return True
    if custom_exclusions:
        custom_lower = {e.lower().strip() for e in custom_exclusions if e.strip()}
        if name_lower in custom_lower:
            return True
        for pattern in custom_lower:
            if pattern in name_lower:
                return True
    return False


def is_binary_content(byte_chunk: bytes) -> bool:
    """
    Detect if raw byte data appears to be binary by checking for null bytes
    or a high proportion of non-printable control characters.
    """
    if not byte_chunk:
        return False
    # Check for null bytes (common in compiled binaries, images, objects)
    if b"\x00" in byte_chunk:
        return True
    # Check ratio of control chars to printable text
    text_characters = (
        bytes(range(32, 127)) + b"\n\r\t\b\f"
    )
    non_text = byte_chunk.translate(None, text_characters)
    if len(byte_chunk) > 0 and len(non_text) / len(byte_chunk) > 0.30:
        return True
    return False


def is_binary_file(file_path: Path, check_size: int = 8192) -> bool:
    """
    Determine if a file is binary using its extension and initial byte inspection.
    """
    ext = file_path.suffix.lower()
    if ext in DEFAULT_EXCLUDED_EXTENSIONS:
        return True
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(check_size)
            return is_binary_content(chunk)
    except (PermissionError, FileNotFoundError, OSError):
        return False


def is_supported_file(file_path: Path, custom_extensions: Optional[Set[str]] = None) -> bool:
    """
    Check if a file should be scanned based on extension or filename.
    """
    filename_lower = file_path.name.lower()
    ext = file_path.suffix.lower()

    if custom_extensions:
        normalized_custom = {
            e.lower().strip() if e.startswith(".") else f".{e.lower().strip()}"
            for e in custom_extensions if e.strip()
        }
        return ext in normalized_custom

    if ext in DEFAULT_SUPPORTED_EXTENSIONS:
        return True

    if filename_lower in SUPPORTED_EXTENSIONLESS_FILES:
        return True

    # Scan private key filenames (e.g. dummy_id_rsa, id_rsa, id_ed25519)
    if any(k in filename_lower for k in ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")):
        return True

    if filename_lower.startswith(".env") or filename_lower in {".secrets", ".credentials", ".npmrc", ".pypirc"}:
        return True

    return False


def is_placeholder_or_dummy(secret: str) -> bool:
    """
    Evaluate if an extracted secret candidate is an obvious placeholder,
    dummy credential, test value, or template variable.
    """
    if not secret:
        return True

    val = secret.strip().strip("\"'`;,(){}[]")
    if not val:
        return True

    val_lower = val.lower()

    # Exact common placeholder match
    if val_lower in COMMON_PLACEHOLDERS:
        return True

    # Check clear placeholder prefixes
    placeholder_prefixes = (
        "your_", "your-", "your.", "<your", "[your",
        "dummy_", "dummy-", "fake_", "fake-",
        "placeholder_", "placeholder-", "sample_", "sample-",
    )
    if val_lower.startswith(placeholder_prefixes):
        return True

    # Check clear placeholder suffixes
    placeholder_suffixes = (
        "_here", "-here", "_dummy", "-dummy", "_placeholder", "-placeholder"
    )
    if val_lower.endswith(placeholder_suffixes):
        return True

    # Check against regex patterns (environment variables, templating)
    for pattern in PLACEHOLDER_REGEXES:
        if pattern.search(val):
            return True

    # Repeated identical characters (e.g. 'aaaaaaaaaa', 'xxxxxxxx')
    if len(val) >= 4 and len(set(val)) <= 2:
        return True

    # Simple incremental sequences
    if val_lower in {"123456", "12345678", "123456789", "abcdef", "qwerty"}:
        return True

    return False
