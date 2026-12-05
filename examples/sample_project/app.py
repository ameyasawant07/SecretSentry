"""
Sample Application showcasing credential handling and potential security risks.
This file contains SYNTHETIC, INACTIVE credentials for security testing purposes.
"""

import os

# FAKE VULNERABLE CREDENTIALS (SYNTHETIC ONLY - FOR AUDIT DEMONSTRATION)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
API_KEY = "ak_9xKmP8vL2qR5tY7wZ4nB6cV1mQ3"

# SAFE TEST PATTERNS / PLACEHOLDERS (SecretSentry will automatically ignore these)
PLACEHOLDER_KEY = "your_api_key_here"
DUMMY_PASSWORD = "dummy_password"
TEMPLATED_VAR = "${PROD_SECRET_TOKEN}"

# SAFE DYNAMIC ENVIRONMENT LOADING (Best practice)
DATABASE_PASSWORD = os.getenv("DB_PASSWORD", "default_local_dev")


def connect_cloud():
    print(f"Connecting to AWS with key: {AWS_ACCESS_KEY_ID[:4]}...")


if __name__ == "__main__":
    connect_cloud()
