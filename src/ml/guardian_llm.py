"""Layer 3: rule-based verdicts with optional constrained LLM advice picker."""
import http.client
import json
import os
from urllib.parse import urlsplit

from .url_intel import run_with_timeout

# Prewritten safe advice options (the LLM can only pick index 0 or 1)
ADVICE = {
    "url": [
        "Check the address before entering credentials.",
        "Open the official site from a saved bookmark.",
    ],
    "email": [
        "Verify the sender through a separate channel.",
        "Never send passwords or codes by email.",
    ],
    "danger": [
        "Avoid interacting with this content.",
        "Report it for review before taking action.",
    ],
}

# Human-readable labels returned to the frontend for each risk tier
VERDICT_LABELS = {
    "safe": "Safe",
    "warning": "Caution / Needs Review",
    "danger": "High Risk",
}


def ask_llm_choice(provider, facts, choices):
    """Ask Ollama or a configured HTTPS LLM to return only index 0 or 1."""
    is_local = provider == "Ollama"
    headers = {"Content-Type": "application/json"}

    if is_local:
        # Talk to a local Ollama server running on this computer
        conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=2)
        path = "/api/chat"
        model_name = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    else:
        # Optional external HTTPS endpoint configured via environment variables
        endpoint = urlsplit(os.getenv("GUARDIAN_CHAT_URL", ""))
        token = os.getenv("GUARDIAN_CHAT_TOKEN")
        model_name = os.getenv("GUARDIAN_CHAT_MODEL")
        if (not token or not model_name or endpoint.scheme != "https" or not endpoint.hostname
                or endpoint.username is not None or endpoint.query or endpoint.fragment):
            return None
        conn = http.client.HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=2)
        path = endpoint.path
        headers["Authorization"] = "Bearer " + token

    payload = {
        "model": model_name,
        "stream": False,
        "messages": [
            {
                "role": "system",
                "content": "Given the evidence, choose the most relevant reasoning and advice pair. Return only 0 or 1.",
            },
            {"role": "user", "content": json.dumps([facts, choices])},
        ],
    }

    try:
        conn.request("POST", path, json.dumps(payload), headers)
        with conn.getresponse() as response:
            if response.status != 200:
                return None
            data = json.loads(response.read(16384))
            message = data if is_local else data["choices"][0]
            # Ignore anything except a single "0" or "1" so the LLM cannot alter the verdict
            reply = message["message"]["content"].strip()
            if reply in ("0", "1"):
                return int(reply)
    finally:
        conn.close()
    return None


def build_verdict(kind, tier, reason, use_llm, ml_score):
    """Format the final Layer 3 verdict and optionally let an LLM pick advice."""
    choices = ADVICE["danger" if tier == "danger" else kind]
    result = {
        "risk_tier": tier,
        "reason": reason,
        "provider": "Rule Guardian",
        "confidence": "low" if tier == "warning" else "moderate",
        "verdict": VERDICT_LABELS[tier],
        "advice": choices[0],
        "advice_provider": "rules",
    }

    # Only contact Ollama or an external LLM when the user ticks the optional box
    if use_llm:
        notes = {
            "url": [
                "The model reads URL patterns. It cannot authenticate the page.",
                "A domain ranking measures popularity. It cannot verify individual links.",
            ],
            "email": [
                "The wording score cannot verify the sender.",
                "Link checks can miss disguised links and attachments.",
            ],
        }[kind]
        pairs = list(zip(notes, choices))
        facts = [kind, tier, reason, round(ml_score, 1)]
        result["advice_provider"] = "rules (LLM unavailable)"

        for provider in ("Ollama", "configured external LLM"):
            choice = run_with_timeout(lambda name=provider: ask_llm_choice(name, facts, pairs), 2.5)
            if type(choice) is int and choice in (0, 1):
                result["supplement"] = notes[choice]
                result["advice"] = choices[choice]
                result["advice_provider"] = provider
                break

    return result


def guardian_decide_url(url, intel, ml_score, features, use_llm=False):
    """Combine Tranco reputation, live checks, URL clues, and model score."""
    parts = urlsplit(url)
    host = parts.hostname
    root = intel.get("root_domain")
    # Only trust parent domain rank when the URL is the main domain or www.
    is_main_host = host in (root, "www." + str(root))
    listed = intel.get("exact_rank") or (intel.get("tranco_rank") if is_main_host else None)

    # Pull out the key signals used by the Layer 3 rule checks
    age_days = intel.get("domain_age_days")
    is_new_domain = age_days is not None and 0 <= age_days < 30
    has_password = intel.get("has_password_form")
    bad_word_count = features.get("num_suspicious_words", 0)
    is_medium_risk = ml_score >= 50
    is_high_risk = ml_score >= 75
    live_failed = intel.get("live_status", "offline") not in ("offline", "sampled")

    # Apply strict rules in priority order (highest risk checked first)

    if is_new_domain and (has_password or is_high_risk):
        tier, reason = "danger", "Recent registration coincides with a password field or high model score."
    elif listed and is_medium_risk:
        tier, reason = "warning", "The URL score conflicts with Tranco reputation. Verify the page separately."
    elif is_high_risk and (bad_word_count >= 2 or (has_password and parts.scheme == "http")):
        tier, reason = "danger", "High URL score with multiple sensitive terms or a cleartext password form."
    elif intel.get("shared_host") or (not is_main_host and not listed):
        tier, reason = "warning", "Parent reputation cannot verify a subdomain or shared page."
    elif is_medium_risk or is_new_domain or bad_word_count >= 2 or intel.get("is_ip") or features.get("is_domain_ip"):
        tier, reason = "warning", "The score or URL structure warrants review. Page safety is unverified."
    elif features.get("external_redirect") or features.get("executable"):
        tier, reason = "warning", "The address contains a nested destination or a downloadable program."
    elif live_failed:
        tier, reason = "warning", "Live evidence is incomplete. Connection failures do not establish phishing."
    elif parts.scheme != "https" or parts.port not in (None, 443) or parts.query or parts.fragment or parts.path not in ("", "/"):
        tier, reason = "warning", "Hostname evidence alone cannot verify this page, port or transport."
    elif listed and ml_score < 50:
        tier, reason = "safe", "Tranco listing and a lower URL score agree for this HTTPS homepage."
    else:
        tier, reason = "warning", "Insufficient independent evidence to establish trust."

    result = build_verdict("url", tier, reason, use_llm, ml_score)

    # Routine deep links alone should not trigger an email warning
    result["review_in_email"] = bool(
        live_failed
        or is_new_domain
        or is_medium_risk
        or bad_word_count
        or intel.get("shared_host")
        or intel.get("is_ip")
        or has_password
        or features.get("external_redirect")
        or features.get("executable")
        or parts.port not in (None, 80, 443)
    )
    return result


def guardian_decide_email(subject, body, ml_score, scanned_links, use_llm=False, skipped=0):
    """Combine the email model score with any scanned embedded links."""
    # Combine the email text score with the riskiest link found inside the body
    link_tiers = {item["risk_tier"] for item in scanned_links}
    needs_link_review = any(
        link["risk_tier"] == "warning"
        and link.get("layer3_guardian", {}).get("review_in_email", True)
        for link in scanned_links
    )

    if "danger" in link_tiers:
        tier, reason = "danger", "At least one embedded link was assessed as high risk."
    elif ml_score >= 75:
        tier, reason = "danger", "The email model strongly matches phishing or spam language."
    elif skipped or needs_link_review or ml_score >= 50:
        tier, reason = "warning", "Some links need review, were skipped, or the email score is elevated."
    elif "warning" in link_tiers and ml_score >= 20:
        tier, reason = "warning", "The email score and unverified links warrant a closer look."
    elif "warning" in link_tiers:
        tier, reason = "safe", "Low risk wording. Some links remain unverified. Check them separately before opening."
    else:
        tier, reason = "safe", "Lower email score with no flagged links. Sender identity remains unverified."

    # Clearly remind users to verify links even when the email wording looks harmless
    result = build_verdict("email", tier, reason, use_llm, ml_score)
    if tier == "safe" and "warning" in link_tiers:
        result["verdict"] = "Lower-risk text / Verify links"
        result["confidence"] = "low"
    return result
