"""
app.py
Minimal Flask backend for CyberShield-AI (URL + Email Phishing Detection).
- Loads real trained models from output/ml_data/ (never hardcodes predictions or metrics).
- Runs 100% locally (never visits submitted URLs and never stores submitted emails).
"""

import json
import re
import sys
from pathlib import Path

import joblib
from flask import Flask, jsonify, render_template, request, send_from_directory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src" / "ml"))
from url_features import extract_url_features, normalize_url

ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"

app = Flask(
    __name__,
    template_folder="frontend",
    static_folder="frontend/assets",
    static_url_path="/assets",
)

# Load trained models & real metrics once at startup
URL_MODEL = joblib.load(ML_DIR / "url_model.pkl")
EMAIL_MODEL = joblib.load(ML_DIR / "email_model.pkl")
METRICS = json.loads((ML_DIR / "metrics.json").read_text(encoding="utf-8"))

LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)


def predict_single_url(url: str) -> dict:
    """Predict Safe (0) vs Malicious (1) on normalized URL + plain-English structural clues."""
    norm_u = normalize_url(url)
    pred = int(URL_MODEL.predict([norm_u])[0])
    prob = float(URL_MODEL.predict_proba([norm_u])[0][1])
    feats = extract_url_features(url)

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
    if not clues and pred == 0:
        clues.append("Normal URL length, character pattern, and structure")
    elif not clues and pred == 1:
        clues.append("Unusual character/path pattern flagged by trained n-gram model")

    return {
        "url": url,
        "prediction": "Malicious / Phishing" if pred == 1 else "Safe",
        "is_malicious": pred,
        "phishing_probability": round(prob * 100, 1),
        "confidence": round((prob if pred == 1 else 1 - prob) * 100, 1),
        "clues": clues,
        "features": feats,
    }


def get_top_email_words(text: str, top_k: int = 6) -> list:
    """Return top words pushing the email prediction (supports LogisticRegression & Calibrated LinearSVC)."""
    if not hasattr(EMAIL_MODEL, "named_steps"):
        return []
    tfidf = EMAIL_MODEL.named_steps.get("tfidf")
    clf = EMAIL_MODEL.named_steps.get("clf")
    if tfidf is None or clf is None:
        return []
    if hasattr(clf, "coef_"):
        coefs = clf.coef_[0]
    elif hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
        coefs = sum(cc.estimator.coef_[0] for cc in clf.calibrated_classifiers_) / len(clf.calibrated_classifiers_)
    else:
        return []
    vec = tfidf.transform([text])
    row = vec.tocoo()
    vocab = tfidf.get_feature_names_out()
    scored = [(float(val * coefs[col]), str(vocab[col])) for col, val in zip(row.col, row.data)]
    scored.sort(key=lambda x: abs(x[0]), reverse=True)
    return [
        {"word": word, "direction": "phishing" if score > 0 else "safe"}
        for score, word in scored[:top_k]
    ]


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
    if not url:
        return jsonify({"error": "Please enter a URL to scan."}), 400
    if len(url) > 2048:
        return jsonify({"error": "URL is too long (max 2048 characters)."}), 400
    return jsonify(predict_single_url(url))


@app.route("/api/scan-email", methods=["POST"])
def api_scan_email():
    data = request.get_json(silent=True) or {}
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", "")).strip()
    if len(subject) + len(body) < 10:
        return jsonify({"error": "Please enter at least 10 characters of email text."}), 400

    combined = (subject + " " + body[:20000]).strip()
    pred = int(EMAIL_MODEL.predict([combined])[0])
    prob = float(EMAIL_MODEL.predict_proba([combined])[0][1])

    # Automatically extract & scan any embedded URLs (never opening them)
    raw_links = list(dict.fromkeys(LINK_PATTERN.findall(subject + " " + body)))[:5]
    scanned_links = [predict_single_url(link.rstrip(".,;:")) for link in raw_links]

    return jsonify({
        "prediction": "Phishing / Spam" if pred == 1 else "Safe",
        "is_malicious": pred,
        "phishing_probability": round(prob * 100, 1),
        "confidence": round((prob if pred == 1 else 1 - prob) * 100, 1),
        "top_words": get_top_email_words(combined),
        "extracted_urls": scanned_links,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
