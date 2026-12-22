"""
src/ml/guardian_llm.py
Layer 3: Final Verdict & Plain-English Explanation.
Fallback order (so the app works even with zero internet or API keys):
  1. Start with a simple safety-first Rule Guardian verdict.
  2. If the user checks "Ask Guardian LLM", try local Ollama (llama3.2:3b).
  3. If Ollama is not running, optionally try GitHub Models (needs GITHUB_TOKEN env var).
"""

import json
import os
import urllib.request

# Local Ollama server address (free & private, no API key needed)
OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2:3b")

# Optional cloud LLM endpoint (used only if GITHUB_TOKEN is set in environment)
GITHUB_MODELS_URL = "https://models.inference.ai.azure.com/chat/completions"


def _parse_json_reply(text):
    """Extract and parse the JSON object inside an LLM reply."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
        if "verdict" in data and "reason" in data:
            return data
    except json.JSONDecodeError:
        return None
    return None


def _call_ollama(prompt, timeout=12):
    """Send Layer 1 + Layer 2 facts to local Ollama and get a JSON verdict back."""
    system_msg = (
        "You are CyberShield Guardian, a careful cybersecurity analyst. "
        "Given Layer 1 domain/live facts and Layer 2 ML score, return ONLY JSON: "
        '{"verdict": "Safe" | "Suspicious — Needs Review" | "High Risk / Malicious", '
        '"reason": "1 concise plain-English sentence", '
        '"advice": "1 short practical user action"}.'
    )
    payload = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": prompt},
        ],
    }
    try:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            OLLAMA_URL,
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = raw.get("message", {}).get("content", "")
        parsed = _parse_json_reply(content)
        if parsed:
            parsed["provider"] = f"Ollama ({OLLAMA_MODEL})"
            return parsed
    except Exception:
        return None
    return None


def _call_github_models(prompt, timeout=10):
    """Optional cloud LLM call if GITHUB_TOKEN is set in your terminal."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        return None

    system_msg = (
        "You are CyberShield Guardian. Return ONLY valid JSON: "
        '{"verdict": "Safe" | "Suspicious — Needs Review" | "High Risk / Malicious", '
        '"reason": "1 concise sentence", "advice": "1 short user action"}.'
    )
    payload = {
        "model": "gpt-4o-mini",
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": prompt},
        ],
    }
    try:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            GITHUB_MODELS_URL,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        content = data["choices"][0]["message"]["content"]
        parsed = _parse_json_reply(content)
        if parsed:
            parsed["provider"] = "GitHub Models (gpt-4o-mini)"
            return parsed
    except Exception:
        return None
    return None


def _tier_from_verdict(verdict):
    """Map a text verdict to a color tier: safe (green), warning (amber), danger (red)."""
    text = verdict.lower()
    if "high" in text or "malicious" in text or "phishing" in text:
        return "danger"
    if "suspicious" in text or "review" in text:
        return "warning"
    return "safe"


def guardian_decide_url(url, intel, ml_prob_pct, feats, use_llm=False):
    """Combine Layer 1 (reputation/live) + Layer 2 (ML score) + optional LLM for a URL."""
    rank = intel.get("tranco_rank")
    age_days = intel.get("domain_age_days")
    ssl_valid = intel.get("ssl_valid")

    # Step 1: Simple rule-based safety decision
    if feats.get("is_domain_ip") == 1 or feats.get("num_at", 0) > 0:
        verdict = "High Risk / Malicious"
        tier = "danger"
        reason = "Uses a raw IP address or '@' redirect trick commonly seen in phishing attacks."
        advice = "Do not open this link or enter any personal details."
    elif rank is not None and rank <= 100000 and feats.get("is_https", 0) == 1 and ssl_valid is not False:
        verdict = "Safe"
        tier = "safe"
        reason = f"Exact root domain '{intel['root_domain']}' is a verified top-ranked site (Tranco #{rank:,}) with HTTPS."
        advice = "Normal precautions apply; always check that the login prompt matches the site."
    elif age_days is not None and age_days < 30 and (ml_prob_pct >= 45 or intel.get("has_password_form")):
        verdict = "High Risk / Malicious"
        tier = "danger"
        reason = f"Very new domain ({age_days} days old) paired with suspicious signals (ML risk {ml_prob_pct}%)."
        advice = "Avoid entering passwords or payment info on newly registered domains."
    elif ml_prob_pct >= 75.0:
        verdict = "High Risk / Malicious"
        tier = "danger"
        reason = f"Unknown domain flagged strongly by URL ML model ({ml_prob_pct}% phishing risk)."
        advice = "Do not click this link; visit the official website by typing its address manually."
    elif ml_prob_pct >= 50.0:
        verdict = "Suspicious — Needs Review"
        tier = "warning"
        reason = f"Domain is not in Tranco Top 100k and ML score is borderline ({ml_prob_pct}%)."
        advice = "Double-check the sender and spelling of the domain before opening."
    else:
        verdict = "Safe"
        tier = "safe"
        reason = f"ML risk score is low ({ml_prob_pct}%) with no high-risk structural red flags."
        advice = "Stay cautious if the message asks for passwords or OTPs."

    provider = "Rule Guardian"

    # Step 2: Optional LLM review when the user checks "Ask Guardian LLM"
    if use_llm:
        prompt = (
            f"URL: {url}\n"
            f"Root domain: {intel.get('root_domain')} | Tranco rank: {rank}\n"
            f"HTTPS scheme: {bool(feats.get('is_https'))} | SSL valid: {ssl_valid} | "
            f"Domain age days: {age_days} | Page title: {intel.get('page_title')} | "
            f"Has password form: {intel.get('has_password_form')}\n"
            f"Raw IP: {bool(feats.get('is_domain_ip'))} | Suspicious keywords: {feats.get('num_suspicious_words')}\n"
            f"Layer 2 ML phishing risk: {ml_prob_pct}%\n"
            f"Baseline assessment: {verdict}"
        )
        llm_res = _call_ollama(prompt)
        if llm_res is None:
            llm_res = _call_github_models(prompt)

        if llm_res:
            # Never let the LLM downgrade a raw IP or very-new-domain danger to "Safe"
            is_hard_danger = (feats.get("is_domain_ip") == 1) or (age_days is not None and age_days < 30)
            llm_tier = _tier_from_verdict(llm_res["verdict"])
            if not (tier == "danger" and llm_tier == "safe" and is_hard_danger):
                verdict = llm_res["verdict"]
                tier = llm_tier
            reason = str(llm_res.get("reason", reason))
            advice = str(llm_res.get("advice", advice))
            provider = llm_res["provider"]

    return {
        "verdict": verdict,
        "risk_tier": tier,
        "reason": reason,
        "advice": advice,
        "provider": provider,
    }


def guardian_decide_email(subject, body, ml_prob_pct, scanned_links, use_llm=False):
    """Combine Layer 1 (embedded links) + Layer 2 (Email ML) + optional LLM for an email."""
    # Count how many embedded links were marked high risk
    high_links = []
    for link_info in scanned_links:
        if link_info.get("risk_tier") == "danger":
            high_links.append(link_info)

    # Step 1: Simple rule-based safety decision
    if len(high_links) > 0:
        verdict = "High Risk / Phishing"
        tier = "danger"
        reason = f"Contains {len(high_links)} high-risk embedded link(s) (email ML risk: {ml_prob_pct}%)."
        advice = "Do not click any links or reply; report or delete the message."
    elif ml_prob_pct >= 75.0:
        verdict = "High Risk / Phishing"
        tier = "danger"
        reason = f"Email text strongly matches phishing/spam language ({ml_prob_pct}% risk)."
        advice = "Verify the sender independently via an official phone number or website."
    elif ml_prob_pct >= 50.0:
        verdict = "Suspicious — Needs Review"
        tier = "warning"
        reason = f"Borderline phishing/spam score ({ml_prob_pct}%)."
        advice = "Check sender address carefully and avoid clicking unexpected links."
    else:
        verdict = "Safe"
        tier = "safe"
        reason = f"Email wording looks normal ({ml_prob_pct}% phishing risk) with no high-risk links."
        advice = "Never share passwords or OTPs by email."

    provider = "Rule Guardian"

    # Step 2: Optional LLM review when the user checks "Ask Guardian LLM"
    if use_llm:
        link_summary = []
        for item in scanned_links:
            link_summary.append((item["url"], item["prediction"]))

        prompt = (
            f"Email subject: {subject[:200]}\n"
            f"Email body snippet: {body[:700]}\n"
            f"Layer 2 Email ML phishing risk: {ml_prob_pct}%\n"
            f"Embedded URL results: {link_summary}"
        )
        llm_res = _call_ollama(prompt)
        if llm_res is None:
            llm_res = _call_github_models(prompt)

        if llm_res:
            # Never let the LLM downgrade an email containing high-risk links to "Safe"
            llm_tier = _tier_from_verdict(llm_res["verdict"])
            if not (len(high_links) > 0 and llm_tier == "safe"):
                verdict = llm_res["verdict"]
                tier = llm_tier
            reason = str(llm_res.get("reason", reason))
            advice = str(llm_res.get("advice", advice))
            provider = llm_res["provider"]

    return {
        "verdict": verdict,
        "risk_tier": tier,
        "reason": reason,
        "advice": advice,
        "provider": provider,
    }
