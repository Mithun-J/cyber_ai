"""Layer 3. Deterministic verdicts, with optional constrained advice selection."""
import http.client
import json
import os
from urllib.parse import urlsplit

from .url_intel import bounded

ADVICE = {
    "url": ["Check the address before entering credentials.", "Open the official site from a saved bookmark."],
    "email": ["Verify the sender through a separate channel.", "Never send passwords or codes by email."],
    "danger": ["Avoid interacting with this content.", "Report it for review before taking action."],
}


def _choose(provider, facts, choices):
    local = provider == "Ollama"
    headers = {"Content-Type": "application/json"}
    if local:
        conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=2)
        path = "/api/chat"
    else:
        endpoint = urlsplit(os.getenv("GUARDIAN_CHAT_URL", ""))
        token = os.getenv("GUARDIAN_CHAT_TOKEN")
        model = os.getenv("GUARDIAN_CHAT_MODEL")
        if (not token or not model or endpoint.scheme != "https" or not endpoint.hostname
                or endpoint.username is not None or endpoint.query or endpoint.fragment):
            return None
        conn = http.client.HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=2)
        path = endpoint.path
        headers["Authorization"] = "Bearer " + token
    payload = {"model": os.getenv("OLLAMA_MODEL", "llama3.2:3b") if local else model,
               "stream": False, "messages": [
                   {"role": "system", "content": "Given the evidence, choose the most relevant reasoning and advice pair. Return only 0 or 1."},
                   {"role": "user", "content": json.dumps([facts, choices])}]}
    try:
        conn.request("POST", path, json.dumps(payload), headers)
        with conn.getresponse() as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(16384))
            reply = (data if local else data["choices"][0])["message"]["content"].strip()
            if reply in ("0", "1"):
                return int(reply)
    finally:
        conn.close()


def verdict(kind, tier, reason, use_llm, score):
    choices = ADVICE["danger" if tier == "danger" else kind]
    result = dict(risk_tier=tier, reason=reason, provider="Rule Guardian",
                  confidence="low" if tier == "warning" else "moderate",
                  verdict={"safe": "Safe", "warning": "Caution / Needs Review", "danger": "High Risk"}[tier],
                  advice=choices[0], advice_provider="rules")
    if use_llm:
        # The provider selects a grounded explanation. Never display generated prose.
        context = {
            "url": ["The model reads URL patterns. It cannot authenticate the page.",
                    "A domain ranking measures popularity. It cannot verify individual links."],
            "email": ["The wording score cannot verify the sender.",
                      "Link checks can miss disguised links and attachments."],
        }[kind]
        pairs = list(zip(context, choices))
        facts = [kind, tier, reason, round(score, 1)]
        result["advice_provider"] = "rules (LLM unavailable)"
        for provider in ("Ollama", "configured external LLM"):
            index = bounded(lambda p=provider: _choose(p, facts, pairs), 2.5)
            if type(index) is int and index in (0, 1):
                result.update(supplement=context[index], advice=choices[index], advice_provider=provider)
                break
    return result


def guardian_decide_url(url, intel, ml_prob_pct, feats, use_llm=False):
    p = urlsplit(url)
    host = p.hostname
    root = intel.get("root_domain")
    listed = intel.get("exact_rank") or (intel.get("tranco_rank") if host in (root, "www."+str(root)) else None)
    age = intel.get("domain_age_days")
    new = age is not None and 0 <= age < 30
    password = intel.get("has_password_form")
    keywords = feats.get("num_suspicious_words", 0)
    elevated = ml_prob_pct >= 50
    strong = ml_prob_pct >= 75
    failed = intel.get("live_status", "offline") not in ("offline", "sampled")
    if new and (password or strong):
        tier, why = "danger", "Recent registration coincides with a password field or high model score."
    elif listed and elevated:
        tier, why = "warning", "The URL score conflicts with Tranco reputation. Verify the page separately."
    elif strong and (keywords >= 2 or (password and p.scheme == "http")):
        tier, why = "danger", "High URL score with multiple sensitive terms or a cleartext password form."
    elif intel.get("shared_host") or (host not in (root, "www."+str(root)) and not listed):
        tier, why = "warning", "Parent reputation cannot verify a subdomain or shared page."
    elif elevated or new or keywords >= 2 or intel.get("is_ip") or feats.get("is_domain_ip"):
        tier, why = "warning", "The score or URL structure warrants review. Page safety is unverified."
    elif feats.get("external_redirect") or feats.get("executable"):
        tier, why = "warning", "The address contains a nested destination or a downloadable program."
    elif failed:
        tier, why = "warning", "Live evidence is incomplete. Connection failures do not establish phishing."
    elif p.scheme != "https" or p.port not in (None, 443) or p.query or p.fragment or p.path not in ("", "/"):
        tier, why = "warning", "Hostname evidence alone cannot verify this page, port or transport."
    elif listed and ml_prob_pct < 50:
        tier, why = "safe", "Tranco listing and a lower URL score agree for this HTTPS homepage."
    else:
        tier, why = "warning", "Insufficient independent evidence to establish trust."
    result = verdict("url", tier, why, use_llm, ml_prob_pct)
    # A normal deep link alone should not make a routine email look fraudulent.
    result["review_in_email"] = bool(
        failed or new or elevated or keywords
        or intel.get("shared_host") or intel.get("is_ip") or password
        or feats.get("external_redirect") or feats.get("executable")
        or p.port not in (None, 80, 443)
    )
    return result


def guardian_decide_email(subject, body, ml_prob_pct, scanned_links, use_llm=False, skipped=0):
    tiers = {item["risk_tier"] for item in scanned_links}
    review = any(link["risk_tier"] == "warning" and
                 link.get("layer3_guardian", {}).get("review_in_email", True)
                 for link in scanned_links)
    if "danger" in tiers:
        tier, why = "danger", "At least one embedded link was assessed as high risk."
    elif ml_prob_pct >= 75:
        tier, why = "danger", "The email model strongly matches phishing or spam language."
    elif skipped or review or ml_prob_pct >= 50:
        tier, why = "warning", "Some links need review, were skipped, or the email score is elevated."
    elif "warning" in tiers and ml_prob_pct >= 20:
        tier, why = "warning", "The email score and unverified links warrant a closer look."
    elif "warning" in tiers:
        tier, why = "safe", "Low risk wording. Some links remain unverified. Check them separately before opening."
    else:
        tier, why = "safe", "Lower email score with no flagged links. Sender identity remains unverified."
    result = verdict("email", tier, why, use_llm, ml_prob_pct)
    if tier == "safe" and "warning" in tiers:
        result["verdict"] = "Lower-risk text / Verify links"
        result["confidence"] = "low"
    return result
