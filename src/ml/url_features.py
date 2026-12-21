"""
src/ml/url_features.py
Simple, safe URL-string feature extractor (20 features).
Shared by both train_url.py and app.py so training and live predictions stay identical.
Never opens or visits the URL.
"""

import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "paypal", "password", "confirm", "free", "bonus", "urgent", "suspended",
]

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "tld_length",
    "is_https",
    "has_www",
    "is_domain_ip",
    "num_subdomains",
    "num_digits",
    "digit_ratio",
    "num_letters",
    "letter_ratio",
    "num_special_chars",
    "special_char_ratio",
    "num_dots",
    "num_hyphens",
    "num_slashes",
    "num_equals",
    "num_qmarks",
    "num_at",
    "num_suspicious_words",
]

IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_url(url: str) -> str:
    """Strip http://, https://, www., and trailing '/' so models learn real URL patterns."""
    u = str(url).strip().lower()
    u = re.sub(r"^https?://", "", u)
    u = re.sub(r"^www\.", "", u)
    return u.rstrip("/")


def extract_url_features(url: str) -> dict:
    """Extract 20 lexical features directly from a URL string."""
    u = str(url).strip()
    u_lower = u.lower()

    # Add a default scheme only for parsing host/path cleanly
    parse_target = u if "://" in u else "http://" + u
    try:
        parsed = urlparse(parse_target)
        domain = (parsed.hostname or "").lower()
    except ValueError:
        domain = ""

    parts = domain.split(".") if domain else []
    tld = parts[-1] if len(parts) >= 2 else ""
    num_subdomains = max(0, len(parts) - 2)
    is_ip = 1 if IP_PATTERN.match(domain) else 0

    url_len = max(len(u), 1)
    num_digits = sum(ch.isdigit() for ch in u)
    num_letters = sum(ch.isalpha() for ch in u)
    num_special = len(u) - num_digits - num_letters
    suspicious_count = sum(1 for word in SUSPICIOUS_WORDS if word in u_lower)

    return {
        "url_length": len(u),
        "domain_length": len(domain),
        "tld_length": len(tld),
        "is_https": 1 if u_lower.startswith("https://") else 0,
        "has_www": 1 if domain.startswith("www.") else 0,
        "is_domain_ip": is_ip,
        "num_subdomains": num_subdomains,
        "num_digits": num_digits,
        "digit_ratio": round(num_digits / url_len, 4),
        "num_letters": num_letters,
        "letter_ratio": round(num_letters / url_len, 4),
        "num_special_chars": num_special,
        "special_char_ratio": round(num_special / url_len, 4),
        "num_dots": u.count("."),
        "num_hyphens": u.count("-"),
        "num_slashes": u.count("/"),
        "num_equals": u.count("="),
        "num_qmarks": u.count("?"),
        "num_at": u.count("@"),
        "num_suspicious_words": suspicious_count,
    }
