"""Extra readable URL counts and checks for the scanner UI (never visits the page)."""
from urllib.parse import unquote, urlsplit

# Common words seen inside phishing or fake links
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "paypal", "password", "confirm", "free", "bonus", "urgent", "suspended",
]


def url_clues(url, intel, model_row):
    """Return simple counts and warning flags derived from the URL string."""
    parts = urlsplit(url)
    host = parts.hostname
    root = intel["root_domain"]
    # Count digits, letters, and punctuation across the full URL string
    digits = sum(ch.isdigit() for ch in url)
    letters = sum(ch.isalpha() for ch in url)
    special = len(url) - digits - letters
    # Decode URL-encoded path/query so hidden redirects and file endings are caught
    query_text = unquote(parts.query)
    path_text = unquote(parts.path).lower()

    return {
        "url_length": len(url),
        "domain_length": len(host),
        "tld_length": len(model_row["ending"]),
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
        "num_suspicious_words": model_row["sensitive_terms"],
        "external_redirect": "://" in query_text,
        "executable": path_text.endswith((".exe", ".msi", ".apk", ".bat", ".scr")),
    }
