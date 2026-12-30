"""Extra facts for the scanner. This module never visits a page."""
from urllib.parse import unquote, urlsplit

# Words commonly seen inside fake or phishing links
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "paypal", "password", "confirm", "free", "bonus", "urgent", "suspended",
]

def url_clues(url, intel, row):
    """Explain the submitted address using simple counts and checks."""
    parts = urlsplit(url)
    host = parts.hostname
    digits = sum(ch.isdigit() for ch in url)
    letters = sum(ch.isalpha() for ch in url)
    special = len(url) - digits - letters
    root = intel["root_domain"]
    return {
        "url_length": len(url),
        "domain_length": len(host),
        "tld_length": len(row["ending"]),
        "is_https": int(parts.scheme == "https"),
        "has_www": int(host.startswith("www.")),
        "is_domain_ip": int(intel["is_ip"]),
        "num_subdomains": max(0, host.count(".") - root.count(".")),
        "num_digits": digits,
        "digit_ratio": round(digits / len(url), 4),
        "num_letters": letters,
        "letter_ratio": round(letters / len(url), 4),
        "num_special_chars": special,
        "special_char_ratio": round(special / len(url), 4),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_slashes": url.count("/"),
        "num_equals": url.count("="),
        "num_qmarks": url.count("?"),
        "num_at": url.count("@"),
        "num_suspicious_words": row["sensitive_terms"],
        "external_redirect": "://" in unquote(parts.query),
        "executable": unquote(parts.path).lower().endswith((".exe", ".msi", ".apk", ".bat", ".scr")),
    }
