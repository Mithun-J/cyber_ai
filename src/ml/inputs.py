"""Shared offline input contract. The suffix list is bundled with tldextract."""
import ipaddress
import re
from urllib.parse import unquote, urlsplit, urlunsplit

import idna
import tldextract

from .url_features import SUSPICIOUS_WORDS

SUFFIX = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.I)
BAD_URL = re.compile(r'[\s\\<>"\x00-\x1f\x7f-\x9f\ud800-\udfff]|%(?![a-fA-F0-9]{2})')


def normalize_url(value):
    if not isinstance(value, str) or not value or len(value) > 2048 or BAD_URL.search(value):
        raise ValueError("Enter a URL without spaces (maximum 2048 characters).")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    try:
        p = urlsplit(value)
        if not p.hostname or p.username is not None or p.port == 0 or p.netloc.endswith(":"):
            raise ValueError
        host = p.hostname
        if host.endswith("."):
            host = host[:-1]
        if ":" in host:
            if "%" in host or not re.fullmatch(r"\[[^]]+\](?::[0-9]+)?", p.netloc):
                raise ValueError
            host = f"[{ipaddress.IPv6Address(host)}]"
        else:
            host = idna.encode(host, uts46=True, std3_rules=True).decode()
            if "." not in host or host.endswith("."):
                raise ValueError
            if re.fullmatch(r"\d+|0x[0-9a-f]+", host.split(".")[-1]):
                ipaddress.IPv4Address(host)
        authority = host + (f":{p.port}" if p.port else "")
        result = urlunsplit((p.scheme, authority, p.path, p.query, p.fragment))
        if len(result) > 2048:
            raise ValueError
        return result
    except (ValueError, UnicodeError):
        raise ValueError("Use HTTP or HTTPS with a valid hostname and port, without credentials.") from None


def root_domain(host):
    parts = SUFFIX(host)
    return parts.registered_domain or host


def model_text(url):
    """Remove the collection-specific www prefix and ignore path/scheme bias."""
    return urlsplit(url).hostname.removeprefix("www.")


def model_features(url):
    """One normalized URL becomes one row, in both the notebook and Flask."""
    host = model_text(url)
    parts = urlsplit(url)
    page = unquote(parts.path + " " + parts.query).lower()
    words = host + " " + page
    labels = host.split(".")
    digits = sum(ch.isdigit() for ch in host)

    # Count meaningful terms anywhere in the URL. A path alone proves nothing.
    sensitive = sum(word in words for word in SUSPICIOUS_WORDS)
    return {
        "host": host,
        "ending": labels[-1],
        "host_length": len(host),
        "longest_label": max(len(label) for label in labels),
        "dots": host.count("."),
        "hyphens": host.count("-"),
        "digits": digits,
        "digit_share": digits / len(host),
        "different_characters": len(set(host)),
        "punycode": int("xn--" in host),
        "sensitive_terms": min(sensitive, 3),
        "credential_terms": int(any(word in words for word in ["signin", "login", "password", "verify"])),
    }
