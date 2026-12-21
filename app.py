"""
app.py
CyberShield-AI — 3-Layer Phishing URL & Email Detection Server:
  - Layer 1 (src/ml/url_intel.py): Tranco Top 100k domain rank + optional safe SSL/RDAP/title check
  - Layer 2 (output/ml_data/*.pkl): Winning trained ML models (XGBoost URL, Linear SVM Email)
  - Layer 3 (src/ml/guardian_llm.py): Guardian decision & explanation (local Ollama llama3.2:3b / Rule fallback)
"""

import json
import re
import sys
from pathlib import Path

import joblib
from flask import Flask, jsonify, render_template, request, send_from_directory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src" / "ml"))
from guardian_llm import guardian_decide_email, guardian_decide_url
from url_features import extract_url_features, normalize_url
from url_intel import inspect_url_intel

ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"

app = Flask(
    __name__,
    template_folder="frontend",
    static_folder="frontend/assets",
    static_url_path="/assets",
)

URL_MODEL = joblib.load(ML_DIR / "url_model.pkl")
EMAIL_MODEL = joblib.load(ML_DIR / "email_model.pkl")
METRICS = json.loads((ML_DIR / "metrics.json").read_text(encoding="utf-8"))

LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)


def _top_features(pipeline, text: str, top_k: int = 5) -> list:
    """Return top n-gram patterns noticed by linear or tree sklearn Pipelines."""
    if not hasattr(pipeline, "named_steps"):
        return []
    tfidf = pipeline.named_steps.get("tfidf")
    clf = pipeline.named_steps.get("clf")
    if tfidf is None or clf is None:
        return []
    vec = tfidf.transform([text])
    row = vec.tocoo()
    vocab = tfidf.get_feature_names_out()
    if hasattr(clf, "coef_"):
        coefs = clf.coef_[0]
        scored = [(float(val * coefs[col]), str(vocab[col])) for col, val in zip(row.col, row.data)]
        scored.sort(key=lambda x: abs(x[0]), reverse=True)
        return [{"word": w, "direction": "phishing" if s > 0 else "safe"} for s, w in scored[:top_k]]
    if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
        coefs = sum(cc.estimator.coef_[0] for cc in clf.calibrated_classifiers_) / len(clf.calibrated_classifiers_)
        scored = [(float(val * coefs[col]), str(vocab[col])) for col, val in zip(row.col, row.data)]
        scored.sort(key=lambda x: abs(x[0]), reverse=True)
        return [{"word": w, "direction": "phishing" if s > 0 else "safe"} for s, w in scored[:top_k]]
    if hasattr(clf, "feature_importances_"):
        imps = clf.feature_importances_
        scored = [(float(val * imps[col]), str(vocab[col])) for col, val in zip(row.col, row.data) if imps[col] > 0]
        scored.sort(key=lambda x: x[0], reverse=True)
        return [{"word": w, "direction": "phishing"} for _, w in scored[:top_k]]
    return []


def predict_single_url(url: str, live_check: bool = False, use_llm: bool = False) -> dict:
    """Run Layer 1 (intel) + Layer 2 (XGBoost ML) + Layer 3 (Guardian) on a URL."""
    norm_u = normalize_url(url)
    intel = inspect_url_intel(url, live_check=live_check)
    feats = extract_url_features(url)

    ml_pred = int(URL_MODEL.predict([norm_u])[0])
    ml_prob_pct = round(float(URL_MODEL.predict_proba([norm_u])[0][1]) * 100, 1)

    guardian = guardian_decide_url(url, intel, ml_prob_pct, feats, use_llm=use_llm)

    clues = []
    if feats["is_https"] == 0:
        clues.append("Does not use HTTPS encryption")
    if feats["is_domain_ip"] == 1:
        clues.append("Uses a raw IP address instead of a domain name")
    if feats["url_length"] > 75:
        clues.append(f"Unusually long URL ({feats['url_length']} characters)")
    if feats["num_subdomains"] >= 2:
        clues.append(f"Multiple subdomains ({feats['num_subdomains']})")
    if feats["num_digits"] >= 5:
        clues.append(f"Many digits in URL ({feats['num_digits']})")
    if feats["num_suspicious_words"] > 0:
        clues.append(f"Contains {feats['num_suspicious_words']} suspicious keyword(s)")
    if feats["num_at"] > 0:
        clues.append("Contains '@' symbol (possible redirect trick)")

    return {
        "url": url,
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": 1 if guardian["risk_tier"] == "danger" else 0,
        "ml_pred": ml_pred,
        "phishing_probability": ml_prob_pct,
        "clues": clues,
        "top_chunks": _top_features(URL_MODEL, norm_u),
        "layer1_intel": intel,
        "layer3_guardian": guardian,
        "features": feats,
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/figures/<path:filename>")
def serve_figure(filename: str):
    return send_from_directory(FIG_DIR, filename)


@app.route("/api/metrics")
def api_metrics():
    return jsonify(METRICS)


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    live_check = bool(data.get("live_check", False))
    use_llm = bool(data.get("use_llm", False))
    if not url:
        return jsonify({"error": "Please enter a URL to scan."}), 400
    if len(url) > 2048:
        return jsonify({"error": "URL is too long (max 2048 characters)."}), 400
    return jsonify(predict_single_url(url, live_check=live_check, use_llm=use_llm))


@app.route("/api/scan-email", methods=["POST"])
def api_scan_email():
    data = request.get_json(silent=True) or {}
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", "")).strip()
    live_check = bool(data.get("live_check", False))
    use_llm = bool(data.get("use_llm", False))
    if len(subject) + len(body) < 10:
        return jsonify({"error": "Please enter at least 10 characters of email text."}), 400

    combined = (subject + " " + body[:10000]).strip()
    ml_pred = int(EMAIL_MODEL.predict([combined])[0])
    ml_prob_pct = round(float(EMAIL_MODEL.predict_proba([combined])[0][1]) * 100, 1)

    raw_links = list(dict.fromkeys(LINK_PATTERN.findall(subject + " " + body)))[:5]
    scanned_links = [
        predict_single_url(link.rstrip(".,;:"), live_check=live_check, use_llm=False)
        for link in raw_links
    ]

    guardian = guardian_decide_email(subject, body, ml_prob_pct, scanned_links, use_llm=use_llm)

    return jsonify({
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": 1 if guardian["risk_tier"] == "danger" else 0,
        "ml_pred": ml_pred,
        "phishing_probability": ml_prob_pct,
        "top_words": _top_features(EMAIL_MODEL, combined, top_k=6),
        "extracted_urls": scanned_links,
        "layer3_guardian": guardian,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
