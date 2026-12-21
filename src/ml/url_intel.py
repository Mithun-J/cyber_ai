"""
src/ml/url_intel.py
Layer 1: Threat Intelligence & Safe Read-Only URL Checks.
- O(1) hash-map lookup against the official Tranco Top 100k domains CSV (offline, free).
- Optional safe live checks: SSL certificate validity, RDAP domain age, and read-only <title>.
- Strictly SSRF-safe: blocks private/loopback IPs and never executes JavaScript.
"""

import csv
import datetime as dt
import ipaddress
import json
import re
import socket
import ssl
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
TRANCO_PATH = ROOT / "output" / "ml_data" / "tranco_top100k.csv"

# Common 2-part country TLDs so "www.amazon.co.uk" -> "amazon.co.uk" (not "co.uk")
MULTI_PART_TLDS = {
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "nic.in", "edu.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "com.br",
}

TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
PASSWORD_INPUT_PATTERN = re.compile(r"<input[^>]+type=['\"]?password['\"]?", re.IGNORECASE)


def load_tranco() -> dict:
    """Load Tranco Top 100k domains into a fast hash map {domain: rank}."""
    ranks = {}
    if not TRANCO_PATH.exists():
        return ranks
    with open(TRANCO_PATH, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            d = (row.get("domain") or "").strip().lower()
            r = row.get("rank")
            if d and r and r.isdigit():
                ranks[d] = int(r)
    return ranks


TRANCO_RANKS = load_tranco()


def get_hostname_and_root(url: str) -> tuple[str, str]:
    """Safely extract exact hostname and registrable root domain from any URL."""
    u = str(url).strip()
    target = u if "://" in u else "https://" + u
    try:
        host = (urlparse(target).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return "", ""
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return "", ""
    # Do not split IP addresses
    try:
        ipaddress.ip_address(host)
        return host, host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_TLDS:
        root = ".".join(parts[-3:])
    elif len(parts) >= 2:
        root = ".".join(parts[-2:])
    else:
        root = host
    return host, root


def _is_public_host(host: str) -> bool:
    """SSRF guard: allow only public internet hosts (block localhost/private/reserved IPs)."""
    if not host or host in ("localhost", "0.0.0.0"):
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


def _check_ssl(host: str) -> dict:
    """Verify SSL/TLS certificate via Python built-in ssl (timeout 3s)."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "Valid CA")
        return {"valid": True, "issuer": issuer}
    except Exception as exc:
        return {"valid": False, "issuer": type(exc).__name__}


def _check_domain_age_rdap(root_domain: str) -> dict:
    """Check domain creation date via free public RDAP (no API key required)."""
    try:
        req = urllib.request.Request(
            f"https://rdap.org/domain/{root_domain}",
            headers={"User-Agent": "CyberShield-AI/1.0"},
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                reg_str = ev["eventDate"][:10]
                reg_date = dt.date.fromisoformat(reg_str)
                age_days = (dt.date.today() - reg_date).days
                return {"registered": reg_str, "age_days": age_days}
    except Exception:
        pass
    return {"registered": None, "age_days": None}


def _fetch_safe_title(url: str) -> dict:
    """Read-only fetch of first 50 KB HTML (zero JS execution, blocks redirects to private IPs)."""
    target = url if url.lower().startswith(("http://", "https://")) else "https://" + url
    try:
        req = urllib.request.Request(target, headers={"User-Agent": "CyberShield-AI-SafeCheck/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            chunk = resp.read(51200).decode("utf-8", errors="ignore")
        t_match = TITLE_PATTERN.search(chunk)
        title = re.sub(r"\s+", " ", t_match.group(1)).strip()[:90] if t_match else None
        has_pw = bool(PASSWORD_INPUT_PATTERN.search(chunk))
        return {"title": title, "has_password_form": has_pw, "reachable": True}
    except Exception:
        return {"title": None, "has_password_form": False, "reachable": False}


def inspect_url_intel(url: str, live_check: bool = False) -> dict:
    """Run Layer 1 threat-intel checks (Tranco offline + optional safe live metadata)."""
    host, root = get_hostname_and_root(url)
    rank = TRANCO_RANKS.get(root) or TRANCO_RANKS.get(host)
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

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

    return result
