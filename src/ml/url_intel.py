"""
src/ml/url_intel.py
Layer 1: Domain Reputation & Optional Safe Live Checks.
  - Looks up the exact root domain in the offline Tranco Top 100k list.
  - Optional live checks: SSL certificate, domain age (RDAP), and page <title>.
  - Security: blocks private/local IPs (SSRF protection) and never runs JavaScript.
"""

import csv
import datetime
import ipaddress
import json
import re
import socket
import ssl
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

# Path to the offline Tranco Top 100k website ranking file
ROOT = Path(__file__).resolve().parents[2]
TRANCO_PATH = ROOT / "output" / "ml_data" / "tranco_top100k.csv"

# Common two-part endings so "www.amazon.co.uk" gives root domain "amazon.co.uk"
MULTI_PART_TLDS = {
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "nic.in", "edu.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "com.br",
}

# Simple regex patterns to read page title and detect password input boxes
TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
PASSWORD_INPUT_PATTERN = re.compile(r"<input[^>]+type=['\"]?password['\"]?", re.IGNORECASE)


def load_tranco():
    """Read Tranco Top 100k CSV into a dictionary: {domain: rank}."""
    ranks = {}
    if not TRANCO_PATH.exists():
        return ranks

    with open(TRANCO_PATH, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            domain = (row.get("domain") or "").strip().lower()
            rank = row.get("rank")
            if domain and rank and rank.isdigit():
                ranks[domain] = int(rank)
    return ranks


# Load Tranco rankings once when the app starts (fast lookup)
TRANCO_RANKS = load_tranco()


def get_hostname_and_root(url):
    """Return (hostname, root_domain) for a URL string."""
    text = str(url).strip()
    if "://" in text:
        target = text
    else:
        target = "https://" + text

    try:
        host = (urlparse(target).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return "", ""

    # Remove leading "www." if present
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return "", ""

    # If the host is an IP address (like 192.168.1.10), return it as-is
    try:
        ipaddress.ip_address(host)
        return host, host
    except ValueError:
        pass

    # Extract the main root domain
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_TLDS:
        root = ".".join(parts[-3:])
    elif len(parts) >= 2:
        root = ".".join(parts[-2:])
    else:
        root = host

    return host, root


def _is_public_host(host):
    """Safety check: block localhost and private network IPs (prevents SSRF)."""
    if not host or host == "localhost" or host == "0.0.0.0":
        return False

    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False

    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local or ip.is_multicast:
                return False
        except ValueError:
            return False

    return True


def _check_ssl(host):
    """Check if the website has a valid HTTPS SSL certificate (3-second timeout)."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                cert = secure_sock.getpeercert()

        # Find the organization that issued the SSL certificate
        issuer = "Valid CA"
        for item in cert.get("issuer", []):
            key = item[0][0]
            value = item[0][1]
            if key == "organizationName":
                issuer = value
        return {"valid": True, "issuer": issuer}
    except Exception as exc:
        return {"valid": False, "issuer": type(exc).__name__}


def _check_domain_age_rdap(root_domain):
    """Look up when the domain was registered using the free public RDAP API."""
    try:
        url = "https://rdap.org/domain/" + root_domain
        req = urllib.request.Request(url, headers={"User-Agent": "CyberShield-AI/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            raw_text = resp.read().decode("utf-8", errors="ignore")
            data = json.loads(raw_text)

        for event in data.get("events", []):
            if event.get("eventAction") == "registration" and event.get("eventDate"):
                reg_str = event["eventDate"][:10]
                reg_date = datetime.date.fromisoformat(reg_str)
                age_days = (datetime.date.today() - reg_date).days
                return {"registered": reg_str, "age_days": age_days}
    except Exception:
        pass

    return {"registered": None, "age_days": None}


def _fetch_safe_title(url):
    """Read ONLY the first 100 KB of HTML text to get the title, password flag, and raw snippet."""
    if url.lower().startswith("http://") or url.lower().startswith("https://"):
        target = url
    else:
        target = "https://" + url

    try:
        req = urllib.request.Request(target, headers={"User-Agent": "CyberShield-AI-SafeCheck/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            chunk = resp.read(102400).decode("utf-8", errors="ignore")

        match = TITLE_PATTERN.search(chunk)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()[:90]
        else:
            title = None

        has_password = bool(PASSWORD_INPUT_PATTERN.search(chunk))
        return {"title": title, "has_password_form": has_password, "reachable": True, "html_snippet": chunk}
    except Exception:
        return {"title": None, "has_password_form": False, "reachable": False, "html_snippet": None}


def inspect_url_intel(url, live_check=False):
    """Run Layer 1 reputation lookup (and optional read-only live checks)."""
    host, root = get_hostname_and_root(url)

    # Check if the root domain (or exact hostname) is in Tranco Top 100k
    rank = TRANCO_RANKS.get(root)
    if rank is None:
        rank = TRANCO_RANKS.get(host)

    # Check if the host is a raw IP address
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    # Default result dictionary (when live_check is turned off)
    result = {
        "hostname": host,
        "root_domain": root,
        "is_ip": is_ip,
        "tranco_rank": rank,
        "is_top_domain": rank is not None,
        "live_checked": False,
        "ssl_valid": None,
        "ssl_issuer": None,
        "domain_registered": None,
        "domain_age_days": None,
        "page_title": None,
        "has_password_form": False,
    }

    # Only run live network checks if user enabled them AND host is a safe public website
    if live_check and not is_ip and _is_public_host(host):
        result["live_checked"] = True

        ssl_info = _check_ssl(host)
        result["ssl_valid"] = ssl_info["valid"]
        result["ssl_issuer"] = ssl_info["issuer"]

        rdap = _check_domain_age_rdap(root)
        result["domain_registered"] = rdap["registered"]
        result["domain_age_days"] = rdap["age_days"]

        page = _fetch_safe_title(url)
        result["page_title"] = page["title"]
        result["has_password_form"] = page["has_password_form"]
        result["_html_snippet"] = page["html_snippet"]

    return result
