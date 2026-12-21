"""
src/ml/url_features.py
Simple URL helper functions:
  1. normalize_url(url)        -> cleans http://, https://, www., and trailing '/'
  2. extract_url_features(url) -> counts 20 simple facts inside a URL string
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


def normalize_url(url):
    """Remove http://, https://, www., and trailing '/' from a URL."""
    text = str(url).strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = re.sub(r"^www\.", "", text)
    return text.rstrip("/")


def extract_url_features(url):
    """Count 20 simple lexical features directly from a URL string."""
    text = str(url).strip()
    text_lower = text.lower()

    # Add a temporary prefix only so urlparse can read the domain cleanly
    if "://" in text:
        parse_target = text
    else:
        parse_target = "http://" + text

    try:
        parsed = urlparse(parse_target)
        domain = (parsed.hostname or "").lower()
    except ValueError:
        domain = ""

    # Split domain by dots to find TLD and number of subdomains
    if domain:
        parts = domain.split(".")
    else:
        parts = []

    if len(parts) >= 2:
        tld = parts[-1]
    else:
        tld = ""

    num_subdomains = len(parts) - 2
    if num_subdomains < 0:
        num_subdomains = 0

    if IP_PATTERN.match(domain):
        is_ip = 1
    else:
        is_ip = 0

    # Count digits, letters, and special characters using simple loops
    num_digits = 0
    num_letters = 0
    for ch in text:
        if ch.isdigit():
            num_digits = num_digits + 1
        elif ch.isalpha():
            num_letters = num_letters + 1
    num_special = len(text) - num_digits - num_letters

    # Count suspicious keywords inside the URL
    suspicious_count = 0
    for word in SUSPICIOUS_WORDS:
        if word in text_lower:
            suspicious_count = suspicious_count + 1

    # Avoid dividing by zero on empty strings
    total_len = len(text)
    if total_len == 0:
        total_len = 1

    if text_lower.startswith("https://"):
        is_https = 1
    else:
        is_https = 0

    if domain.startswith("www."):
        has_www = 1
    else:
        has_www = 0

    return {
        "url_length": len(text),
        "domain_length": len(domain),
        "tld_length": len(tld),
        "is_https": is_https,
        "has_www": has_www,
        "is_domain_ip": is_ip,
        "num_subdomains": num_subdomains,
        "num_digits": num_digits,
        "digit_ratio": round(num_digits / total_len, 4),
        "num_letters": num_letters,
        "letter_ratio": round(num_letters / total_len, 4),
        "num_special_chars": num_special,
        "special_char_ratio": round(num_special / total_len, 4),
        "num_dots": text.count("."),
        "num_hyphens": text.count("-"),
        "num_slashes": text.count("/"),
        "num_equals": text.count("="),
        "num_qmarks": text.count("?"),
        "num_at": text.count("@"),
        "num_suspicious_words": suspicious_count,
    }
