"""Shared offline URL validation and feature extraction (used by notebooks and Flask)."""
import ipaddress
import re
from urllib.parse import unquote, urlsplit, urlunsplit

import idna
import tldextract

from .url_features import SUSPICIOUS_WORDS

# Bundled public-suffix parser (no internet download needed)
DOMAIN_PARSER = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
# Regex to pull http/https/www links out of email text
LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.I)
# Block spaces, backslashes, control chars, and broken % encodings
INVALID_CHARS = re.compile(r'[\s\\<>"\x00-\x1f\x7f-\x9f\ud800-\udfff]|%(?![a-fA-F0-9]{2})')


def normalize_url(raw_url):
    """Clean and validate a URL string, raising ValueError if unsafe or invalid."""
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 2048 or INVALID_CHARS.search(raw_url):
        raise ValueError("Enter a URL without spaces (maximum 2048 characters).")

    # Default bare domains (like example.com) to HTTPS before parsing
    if not re.match(r"^https?://", raw_url, re.I):
        raw_url = "https://" + raw_url

    try:
        parts = urlsplit(raw_url)
        # Reject empty hosts, user:pass@ URLs, port 0, or trailing empty colons
        if not parts.hostname or parts.username is not None or parts.port == 0 or parts.netloc.endswith(":"):
            raise ValueError

        host = parts.hostname.rstrip(".")
        if ":" in host:
            # IPv6 address must be wrapped in brackets without zone IDs
            if "%" in host or not re.fullmatch(r"\[[^]]+\](?::[0-9]+)?", parts.netloc):
                raise ValueError
            host = f"[{ipaddress.IPv6Address(host)}]"
        else:
            # Convert internationalized domain names to safe ASCII punycode
            host = idna.encode(host, uts46=True, std3_rules=True).decode()
            if "." not in host or host.endswith("."):
                raise ValueError
            # Validate dotted-number hosts as proper IPv4 addresses
            if re.fullmatch(r"\d+|0x[0-9a-f]+", host.split(".")[-1]):
                ipaddress.IPv4Address(host)

        netloc = host + (f":{parts.port}" if parts.port else "")
        clean_url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        if len(clean_url) > 2048:
            raise ValueError
        return clean_url
    except (ValueError, UnicodeError):
        raise ValueError("Use HTTP or HTTPS with a valid hostname and port, without credentials.") from None


def root_domain(host):
    """Return the registered root domain (e.g. mail.google.com -> google.com)."""
    parsed = DOMAIN_PARSER(host)
    return parsed.registered_domain or host


def model_text(url):
    """Return hostname without leading www prefix."""
    return urlsplit(url).hostname.removeprefix("www.")


def model_features(url):
    """Build one feature dictionary for the URL classifier."""
    host = model_text(url)
    parts = urlsplit(url)
    path_and_query = unquote(parts.path + " " + parts.query).lower()
    all_text = host + " " + path_and_query
    host_parts = host.split(".")
    digits = sum(ch.isdigit() for ch in host)

    # Count suspicious keywords anywhere in host, path, or query
    bad_word_count = sum(word in all_text for word in SUSPICIOUS_WORDS)
    has_login_word = any(word in all_text for word in ["signin", "login", "password", "verify"])

    # Build the exact 10 numeric + 2 text fields expected by url_best.pkl
    return {
        "host": host,
        "ending": host_parts[-1],
        "host_length": len(host),
        "longest_label": max(len(part) for part in host_parts),
        "dots": host.count("."),
        "hyphens": host.count("-"),
        "digits": digits,
        "digit_share": digits / len(host),
        "different_characters": len(set(host)),
        "punycode": int("xn--" in host),
        "sensitive_terms": min(bad_word_count, 3),
        "credential_terms": int(has_login_word),
    }
