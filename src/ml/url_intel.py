"""Layer 1. Offline Tranco and optional bounded, address-pinned HTTP checks."""
import csv
import datetime
import http.client
import io
import zipfile
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from .inputs import normalize_url, root_domain

TRANCO_PATH = Path(__file__).resolve().parents[2] / "output/ml_data/tranco_top1m.zip"
SLOTS = threading.BoundedSemaphore(6)
MAX_BYTES = 102400
SHARED = ("sites.google.com", "docs.google.com", "drive.google.com", "github.io",
          "blogspot.com", "wordpress.com", "pages.dev", "vercel.app", "netlify.app",
          "web.app", "amazonaws.com", "forms.gle", "bit.ly", "tinyurl.com")


def load_tranco():
    """The official archive has two columns without a header."""
    try:
        with zipfile.ZipFile(TRANCO_PATH) as archive:
            with archive.open("top-1m.csv") as file:
                reader = csv.reader(io.TextIOWrapper(file, encoding="utf-8"))
                return {host.lower(): int(rank) for rank, host in reader}
    except (OSError, ValueError, KeyError, csv.Error, zipfile.BadZipFile):
        return {}


TRANCO_RANKS = load_tranco()


def bounded(fn, seconds):
    """Cap Flask wait time even for blocking system DNS or trickling responses."""
    if seconds <= 0 or not SLOTS.acquire(blocking=False):
        return None
    result = []

    def work():
        try:
            result.append(fn())
        except Exception:
            # Dependency errors can contain request URLs. Never log or return them.
            pass
        finally:
            SLOTS.release()

    thread = threading.Thread(target=work, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        SLOTS.release()
        return None
    thread.join(seconds)
    return result[0] if result else None


def public_address(host):
    # Conservative IPv4 transport. Reject mixed public/private answers, including AAAA.
    addresses = [ipaddress.ip_address(info[4][0])
                 for info in socket.getaddrinfo(host + ".", None, type=socket.SOCK_STREAM)]
    if any(str(ip) == "168.63.129.16" or not ip.is_global or ip.is_multicast or ip.is_reserved or
           (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo))
           for ip in addresses):
        return None
    return next((str(ip) for ip in addresses if ip.version == 4), None)


def get_public(p, address, deadline, evidence):
    """Connect directly to the checked IP. Keep original hostname for SNI and Host."""
    port = 443 if p.scheme == "https" else 80
    remaining = deadline - time.monotonic()
    if remaining <= 0 or p.port not in (None, port):
        return None
    conn = http.client.HTTPConnection(address, port, timeout=min(2, remaining))
    try:
        conn.connect()
        if p.scheme == "https":
            conn.sock = ssl.create_default_context().wrap_socket(conn.sock, server_hostname=p.hostname)
            evidence["ssl_valid"] = True
        target = quote(p.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if p.query:
            target += "?" + quote(p.query, safe="/?%:@!$&'()*+,;=-._~")
        conn.request("GET", target, headers={"Host": p.hostname, "Connection": "close",
                                             "User-Agent": "CyberShield/2"})
        with conn.getresponse() as response:
            # http.client never follows redirects, including on RDAP requests.
            if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                return None
            data = bytearray()
            while len(data) < MAX_BYTES and time.monotonic() < deadline:
                chunk = response.read1(min(MAX_BYTES - len(data), 8192))
                if not chunk:
                    break
                data.extend(chunk)
            return response.headers.get_content_type(), data.decode("utf-8", "replace")
    finally:
        conn.close()


def live_page(p, deadline):
    evidence = {"live_status": "unavailable"}
    try:
        address = public_address(p.hostname)
        if not address:
            return {"live_status": "blocked_or_unsupported"}
        evidence["dns_public"] = True
        page = get_public(p, address, deadline, evidence)
        if page and page[0] == "text/html" and page[1]:
            html = page[1]
            title = re.search(r"<title\b[^>]{0,512}>(.{1,512}?)</title>", html, re.I | re.S)
            evidence.update(live_status="sampled", page_title=title[1].strip()[:90] if title else None,
                            has_password_form=bool(re.search(
                                r"""<input\b[^>]{0,1024}\btype\s*=\s*['"]?password\b""", html, re.I)))
    except (OSError, ValueError, http.client.HTTPException):
        pass
    return evidence


def age_info(root, deadline):
    address = public_address("rdap.org")
    if address:
        page = get_public(urlsplit("https://rdap.org/domain/" + root), address, deadline, {})
        if page:
            for event in json.loads(page[1]).get("events", []):
                if event.get("eventAction") == "registration":
                    date = datetime.date.fromisoformat(event["eventDate"][:10])
                    days = (datetime.date.today() - date).days
                    if days >= 0:
                        return dict(domain_registered=date.isoformat(), domain_age_days=days)


def inspect_url_intel(url, live_check=False, deadline=None):
    p = urlsplit(normalize_url(url))
    host = p.hostname
    root = root_domain(host)
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    exact = TRANCO_RANKS.get(host)
    parent = TRANCO_RANKS.get(root) if host != root else None
    shared = any(host == s or host.endswith("." + s) for s in SHARED)
    result = dict(hostname=host, root_domain=root, is_ip=is_ip, shared_host=shared,
                  tranco_rank=exact or parent, exact_rank=exact, parent_rank=parent,
                  is_top_domain=bool(exact or parent), tranco_available=bool(TRANCO_RANKS),
                  live_checked=False, live_status="offline", dns_public=None, ssl_valid=None,
                  domain_registered=None, domain_age_days=None, page_title=None, has_password_form=None)
    if not live_check:
        return result
    if is_ip or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid", ".onion",
                               ".home.arpa", ".example")) or p.port not in (None, 443 if p.scheme == "https" else 80):
        result["live_status"] = "blocked_or_unsupported"
        return result
    if deadline is None:
        deadline = time.monotonic() + 4
    result.update(live_checked=True, live_status="unavailable")
    result.update(bounded(lambda: live_page(p, deadline), min(3, deadline-time.monotonic())) or {})
    if result["dns_public"]:
        result.update(bounded(lambda: age_info(root, deadline), min(1, deadline-time.monotonic())) or {})
    return result
