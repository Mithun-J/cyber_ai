"""
src/ml/guardian_llm.py
Layer 3: Guardian Decision & Plain-English Explanation Layer.
Uses local Ollama (llama3.2:3b) first (100% free & private, zero API key needed).
Falls back cleanly to optional GITHUB_TOKEN (if set in env) or deterministic Rule Guardian.
"""

import json
import os
import urllib.request

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2:3b")
GITHUB_MODELS_URL = "https://models.inference.ai.azure.com/chat/completions"


def _parse_json_reply(text: str) -> dict | None:
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        obj = json.loads(text[start : end + 1])
        if "verdict" in obj and "reason" in obj:
            return obj
    except json.JSONDecodeError:
        return None
    return None


def _call_ollama(prompt: str, timeout: int = 12) -> dict | None:
    payload = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "format": "json",
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are CyberShield Guardian, a careful cybersecurity analyst. "
                    "Given Layer 1 domain/live facts and Layer 2 ML score, return ONLY JSON: "
                    '{"verdict": "Safe" | "Suspicious — Needs Review" | "High Risk / Malicious", '
                    '"reason": "1 concise plain-English sentence", '
                    '"advice": "1 short practical user action"}.'
                ),
            },
            {"role": "user", "content": prompt},
        ],
    }
    try:
        req = urllib.request.Request(
            OLLAMA_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        parsed = _parse_json_reply(data.get("message", {}).get("content", ""))
        if parsed:
            parsed["provider"] = f"Ollama ({OLLAMA_MODEL})"
            return parsed
    except Exception:
        return None
    return None


def _call_github_models(prompt: str, timeout: int = 10) -> dict | None:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        return None
    payload = {
        "model": "gpt-4o-mini",
        "temperature": 0.1,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are CyberShield Guardian. Return ONLY valid JSON: "
                    '{"verdict": "Safe" | "Suspicious — Needs Review" | "High Risk / Malicious", '
                    '"reason": "1 concise sentence", "advice": "1 short user action"}.'
                ),
            },
            {"role": "user", "content": prompt},
        ],
    }
    try:
        req = urllib.request.Request(
            GITHUB_MODELS_URL,
            data=json.dumps(payload).encode("utf-8"),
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


def _tier_from_verdict(verdict: str) -> str:
    v = verdict.lower()
    if "high" in v or "malicious" in v or "phishing" in v:
        return "danger"
    if "suspicious" in v or "review" in v:
        return "warning"
    return "safe"


def guardian_decide_url(url: str, intel: dict, ml_prob_pct: float, feats: dict, use_llm: bool = False) -> dict:
    """Combine Layer 1 (reputation/live) + Layer 2 (ML) + optional Layer 3 LLM cleanly."""
    rank = intel.get("tranco_rank")
    age_days = intel.get("domain_age_days")
    ssl_valid = intel.get("ssl_valid")

    # Safety-first deterministic baseline decision
    if feats.get("is_domain_ip") == 1 or feats.get("num_at", 0) > 0:
        verdict, tier = "High Risk / Malicious", "danger"
        reason = "Uses a raw IP address or '@' redirect trick commonly seen in phishing attacks."
        advice = "Do not open this link or enter any personal details."
    elif rank is not None and rank <= 100000 and feats.get("is_https", 0) == 1 and ssl_valid is not False:
        verdict, tier = "Safe", "safe"
        reason = f"Exact root domain '{intel['root_domain']}' is a verified top-ranked site (Tranco #{rank:,}) with HTTPS."
        advice = "Normal precautions apply; always check that the login prompt matches the site."
    elif age_days is not None and age_days < 30 and (ml_prob_pct >= 45 or intel.get("has_password_form")):
        verdict, tier = "High Risk / Malicious", "danger"
        reason = f"Very new domain ({age_days} days old) paired with suspicious signals (ML risk {ml_prob_pct}%)."
        advice = "Avoid entering passwords or payment info on newly registered domains."
    elif ml_prob_pct >= 75.0:
        verdict, tier = "High Risk / Malicious", "danger"
        reason = f"Unknown domain flagged strongly by URL ML model ({ml_prob_pct}% phishing risk)."
        advice = "Do not click this link; visit the official website by typing its address manually."
    elif ml_prob_pct >= 50.0:
        verdict, tier = "Suspicious — Needs Review", "warning"
        reason = f"Domain is not in Tranco Top 100k and ML score is borderline ({ml_prob_pct}%)."
        advice = "Double-check the sender and spelling of the domain before opening."
    else:
        verdict, tier = "Safe", "safe"
        reason = f"ML risk score is low ({ml_prob_pct}%) with no high-risk structural red flags."
        advice = "Stay cautious if the message asks for passwords or OTPs."

    provider = "Rule Guardian"

    # Optionally ask Layer 3 LLM (Ollama local or GitHub Models env token)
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
        llm_res = _call_ollama(prompt) or _call_github_models(prompt)
        if llm_res:
            # Never let an LLM downgrade a verified raw-IP or brand-new password phishing attack to Safe
            if not (tier == "danger" and _tier_from_verdict(llm_res["verdict"]) == "safe" and (feats.get("is_domain_ip") == 1 or (age_days is not None and age_days < 30))):
                verdict = llm_res["verdict"]
                tier = _tier_from_verdict(verdict)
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


def guardian_decide_email(subject: str, body: str, ml_prob_pct: float, scanned_links: list, use_llm: bool = False) -> dict:
    """Combine Layer 1 (embedded links) + Layer 2 (Email ML) + optional Layer 3 LLM."""
    high_links = [x for x in scanned_links if x.get("risk_tier") == "danger"]

    if high_links:
        verdict, tier = "High Risk / Phishing", "danger"
        reason = f"Contains {len(high_links)} high-risk embedded link(s) (email ML risk: {ml_prob_pct}%)."
        advice = "Do not click any links or reply; report or delete the message."
    elif ml_prob_pct >= 75.0:
        verdict, tier = "High Risk / Phishing", "danger"
        reason = f"Email text strongly matches phishing/spam language ({ml_prob_pct}% risk)."
        advice = "Verify the sender independently via an official phone number or website."
    elif ml_prob_pct >= 50.0:
        verdict, tier = "Suspicious — Needs Review", "warning"
        reason = f"Borderline phishing/spam score ({ml_prob_pct}%)."
        advice = "Check sender address carefully and avoid clicking unexpected links."
    else:
        verdict, tier = "Safe", "safe"
        reason = f"Email wording looks normal ({ml_prob_pct}% phishing risk) with no high-risk links."
        advice = "Never share passwords or OTPs by email."

    provider = "Rule Guardian"

    if use_llm:
        prompt = (
            f"Email subject: {subject[:200]}\n"
            f"Email body snippet: {body[:700]}\n"
            f"Layer 2 Email ML phishing risk: {ml_prob_pct}%\n"
            f"Embedded URL results: {[(x['url'], x['prediction']) for x in scanned_links]}"
        )
        llm_res = _call_ollama(prompt) or _call_github_models(prompt)
        if llm_res:
            if not (high_links and _tier_from_verdict(llm_res["verdict"]) == "safe"):
                verdict = llm_res["verdict"]
                tier = _tier_from_verdict(verdict)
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
