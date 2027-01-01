"""Layer 1: offline Tranco lookup and optional safe, time-limited live checks."""
import csv
import datetime
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import quote, urlsplit

from .inputs import normalize_url, root_domain

# Local offline Tranco Top 1 million ranking archive
TRANCO_PATH = Path(__file__).resolve().parents[2] / "output/ml_data/tranco_top1m.zip"
# Limit concurrent live network checks so traffic spikes cannot exhaust threads
LIVE_SLOTS = threading.BoundedSemaphore(6)
# Read at most 100 KB per live HTML/RDAP response
MAX_BYTES = 102400

# Shared hosting/shortener domains where parent rank cannot prove one page is safe
SHARED_PLATFORMS = (
    "sites.google.com", "docs.google.com", "drive.google.com", "github.io",
    "blogspot.com", "wordpress.com", "pages.dev", "vercel.app", "netlify.app",
    "web.app", "amazonaws.com", "forms.gle", "bit.ly", "tinyurl.com",
)


def load_tranco():
    """Read the top 1 million domain ranking archive into a dictionary."""
    try:
        # Map lowercase domain name -> integer popularity rank (1 = most popular)
        with zipfile.ZipFile(TRANCO_PATH) as archive:
            with archive.open("top-1m.csv") as csv_file:
                reader = csv.reader(io.TextIOWrapper(csv_file, encoding="utf-8"))
                return {host.lower(): int(rank) for rank, host in reader}
    except (OSError, ValueError, KeyError, csv.Error, zipfile.BadZipFile):
        return {}


TRANCO_RANKS = load_tranco()


def run_with_timeout(task, seconds):
    """Run a network task in a daemon thread so Flask never hangs."""
    if seconds <= 0 or not LIVE_SLOTS.acquire(blocking=False):
        return None

    output = []

    def worker():
        try:
            output.append(task())
        except Exception:
            # Skip logging raw dependency errors because they may hold private URLs
            pass
        finally:
            LIVE_SLOTS.release()

    thread = threading.Thread(target=worker, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        LIVE_SLOTS.release()
        return None

    # Wait up to `seconds` for the thread to finish; return None if it times out
    thread.join(seconds)
    return output[0] if output else None


def find_public_ipv4(host):
    """Resolve DNS and only allow hosts whose records are all public."""
    # Trailing dot forces a full DNS lookup without local search suffixes
    records = socket.getaddrinfo(host + ".", None, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(entry[4][0]) for entry in records]

    # Block private, loopback, link-local, multicast, Azure metadata, and mapped IPv6
    for addr in addresses:
        is_special_v6 = addr.version == 6 and (addr.ipv4_mapped or addr.sixtofour or addr.teredo)
        if (str(addr) == "168.63.129.16" or not addr.is_global
                or addr.is_multicast or addr.is_reserved or is_special_v6):
            return None

    return next((str(addr) for addr in addresses if addr.version == 4), None)


def fetch_public_page(parts, public_ip, deadline, evidence):
    """Connect directly to the verified public IP while keeping the original Host header."""
    port = 443 if parts.scheme == "https" else 80
    time_left = deadline - time.monotonic()
    if time_left <= 0 or parts.port not in (None, port):
        return None

    conn = http.client.HTTPConnection(public_ip, port, timeout=min(2, time_left))
    try:
        conn.connect()
        if parts.scheme == "https":
            # Verify TLS certificate against the real hostname, not the raw IP
            conn.sock = ssl.create_default_context().wrap_socket(conn.sock, server_hostname=parts.hostname)
            evidence["ssl_valid"] = True

        request_path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            request_path += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")

        headers = {"Host": parts.hostname, "Connection": "close", "User-Agent": "CyberShield/2"}
        conn.request("GET", request_path, headers=headers)

        with conn.getresponse() as response:
            # Never follow redirects automatically
            if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                return None

        # Read raw HTML/JSON in small chunks up to MAX_BYTES or deadline
            raw_bytes = bytearray()
            while len(raw_bytes) < MAX_BYTES and time.monotonic() < deadline:
                chunk = response.read1(min(MAX_BYTES - len(raw_bytes), 8192))
                if not chunk:
                    break
                raw_bytes.extend(chunk)
            return response.headers.get_content_type(), raw_bytes.decode("utf-8", "replace")
    finally:
        conn.close()


def check_live_page(parts, deadline):
    """Sample SSL validity, HTML title, and password input presence."""
    evidence = {"live_status": "unavailable"}
    try:
        public_ip = find_public_ipv4(parts.hostname)
        if not public_ip:
            return {"live_status": "blocked_or_unsupported"}

        evidence["dns_public"] = True
        fetched = fetch_public_page(parts, public_ip, deadline, evidence)
        if fetched and fetched[0] == "text/html" and fetched[1]:
            html = fetched[1]
            title_match = re.search(r"<title\b[^>]{0,512}>(.{1,512}?)</title>", html, re.I | re.S)
            password_match = re.search(
                r"""<input\b[^>]{0,1024}\btype\s*=\s*['"]?password\b""",
                html,
                re.I,
            )
            evidence["live_status"] = "sampled"
            evidence["page_title"] = title_match[1].strip()[:90] if title_match else None
            evidence["has_password_form"] = bool(password_match)
    except (OSError, ValueError, http.client.HTTPException):
        pass
    return evidence


def check_domain_age(root, deadline):
    """Look up domain registration date via RDAP."""
    public_ip = find_public_ipv4("rdap.org")
    if not public_ip:
        return None

    fetched = fetch_public_page(urlsplit("https://rdap.org/domain/" + root), public_ip, deadline, {})
    if not fetched:
        return None

    events = json.loads(fetched[1]).get("events", [])
    for item in events:
        if item.get("eventAction") == "registration":
            reg_date = datetime.date.fromisoformat(item["eventDate"][:10])
            age_days = (datetime.date.today() - reg_date).days
            if age_days >= 0:
                return {"domain_registered": reg_date.isoformat(), "domain_age_days": age_days}
    return None


def inspect_url_intel(url, live_check=False, deadline=None):
    """Return offline Tranco info plus optional read-only live page checks."""
    parts = urlsplit(normalize_url(url))
    host = parts.hostname
    root = root_domain(host)

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    # Check exact subdomain rank first, then parent root domain rank separately
    exact_rank = TRANCO_RANKS.get(host)
    parent_rank = TRANCO_RANKS.get(root) if host != root else None
    is_shared = any(host == domain or host.endswith("." + domain) for domain in SHARED_PLATFORMS)

    intel = {
        "hostname": host,
        "root_domain": root,
        "is_ip": is_ip,
        "shared_host": is_shared,
        "tranco_rank": exact_rank or parent_rank,
        "exact_rank": exact_rank,
        "parent_rank": parent_rank,
        "is_top_domain": bool(exact_rank or parent_rank),
        "tranco_available": bool(TRANCO_RANKS),
        "live_checked": False,
        "live_status": "offline",
        "dns_public": None,
        "ssl_valid": None,
        "domain_registered": None,
        "domain_age_days": None,
        "page_title": None,
        "has_password_form": None,
    }

    # Default path: skip all outbound network calls when live_check is off
    if not live_check:
        return intel

    # Refuse raw IPs, local/internal suffixes, and non-standard ports (SSRF guard)
    blocked_suffixes = (
        ".local", ".internal", ".localhost", ".test", ".invalid",
        ".onion", ".home.arpa", ".example",
    )
    expected_port = 443 if parts.scheme == "https" else 80
    if is_ip or host.endswith(blocked_suffixes) or parts.port not in (None, expected_port):
        intel["live_status"] = "blocked_or_unsupported"
        return intel

    if deadline is None:
        deadline = time.monotonic() + 4

    # Give page check up to 3s and RDAP age check up to 1s within the 4s budget
    intel["live_checked"] = True
    intel["live_status"] = "unavailable"
    page_info = run_with_timeout(lambda: check_live_page(parts, deadline), min(3, deadline - time.monotonic()))
    if page_info:
        intel.update(page_info)

    if intel["dns_public"]:
        age_data = run_with_timeout(lambda: check_domain_age(root, deadline), min(1, deadline - time.monotonic()))
        if age_data:
            intel.update(age_data)

    return intel
