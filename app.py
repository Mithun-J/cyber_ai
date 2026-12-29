"""
app.py
Simple Flask web server for CyberShield-AI (URL + Email Phishing Detection).
  - Layer 1 (src/ml/url_intel.py): Tranco Top 100k + optional safe SSL/RDAP/HTML check
  - Layer 2 (output/ml_data/*.pkl): Winning ML models with One-Hot Encoding:
      * URL   : LightGBM (url_model_phiusiil.pkl, PhiUSIIL 57 cols -> 49 numeric + OHE TLD)
      * Email : Linear SVM (email_model_ohe.pkl, TF-IDF + OHE urls flag)
  - Layer 3 (src/ml/guardian_llm.py): Plain-English verdict (Ollama or Rule fallback)
Run with: python app.py
"""

import json
import re
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, jsonify, redirect, render_template, request, send_from_directory

from src.ml.guardian_llm import guardian_decide_email, guardian_decide_url
from src.ml.url_features import extract_phiusiil_row, extract_url_features
from src.ml.url_intel import inspect_url_intel

# Project folders
ROOT = Path(__file__).resolve().parent
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"

# Create the Flask web application and point it to frontend/
app = Flask(
    __name__,
    template_folder="frontend",
    static_folder="frontend/assets",
    static_url_path="/assets",
)

# Load trained models, PhiUSIIL stats, and evaluation metrics once at startup
URL_MODEL = joblib.load(ML_DIR / "url_model_phiusiil.pkl")
EMAIL_MODEL = joblib.load(ML_DIR / "email_model_ohe.pkl")
PHIUSIIL_STATS = json.loads((ML_DIR / "phiusiil_stats.json").read_text(encoding="utf-8"))
METRICS = json.loads((ML_DIR / "metrics.json").read_text(encoding="utf-8"))

# Regex pattern to find web links pasted inside an email body
LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)


def _sort_by_strength(item):
    """Sort key: rank words by biggest impact (positive or negative)."""
    return abs(item[0])


def _sort_by_importance(item):
    """Sort key: rank feature importances from highest to lowest."""
    return item[0]


def _top_email_words(combined_text, top_k=6):
    """Return the top words influencing the Email Linear SVM (OHE) prediction."""
    prep = EMAIL_MODEL.named_steps.get("preprocess")
    clf = EMAIL_MODEL.named_steps.get("clf")
    if prep is None or clf is None:
        return []

    tfidf = prep.named_transformers_.get("text")
    if tfidf is None or not getattr(clf, "calibrated_classifiers_", None):
        return []

    # Average linear weights across calibration CV folds
    total_coefs = None
    count = len(clf.calibrated_classifiers_)
    for cc in clf.calibrated_classifiers_:
        coef = cc.estimator.coef_[0]
        total_coefs = coef.copy() if total_coefs is None else total_coefs + coef
    avg_coefs = total_coefs / count

    vec = tfidf.transform([combined_text])
    row = vec.tocoo()
    vocab = tfidf.get_feature_names_out()

    scored = []
    for col, val in zip(row.col, row.data):
        scored.append((float(val * avg_coefs[col]), str(vocab[col])))
    scored.sort(key=_sort_by_strength, reverse=True)

    output = []
    for score, word in scored[:top_k]:
        direction = "phishing" if score > 0 else "safe"
        output.append({"word": word, "direction": direction})
    return output


def _top_url_features(row_dict, top_k=5):
    """Return the top PhiUSIIL features noticed by the LightGBM model."""
    prep = URL_MODEL.named_steps.get("preprocess")
    clf = URL_MODEL.named_steps.get("clf")
    if prep is None or clf is None or not hasattr(clf, "feature_importances_"):
        return []

    names = prep.get_feature_names_out()
    imps = clf.feature_importances_
    scored = []
    for idx, val in enumerate(imps):
        if val > 0:
            clean_name = str(names[idx]).replace("num__", "").replace("cat__", "")
            scored.append((float(val), clean_name))
    scored.sort(key=_sort_by_importance, reverse=True)

    output = []
    for _, name in scored[:top_k]:
        output.append({"word": name, "direction": "safe"})
    return output


def predict_single_url(url, live_check=False, use_llm=False):
    """Run all 3 layers (Layer 1 intel + Layer 2 LightGBM + Layer 3 Guardian) on one URL."""
    intel = inspect_url_intel(url, live_check=live_check)
    html_snippet = intel.pop("_html_snippet", None)
    feats = extract_url_features(url)

    # Layer 2: Build the 50 PhiUSIIL columns (49 numeric + TLD) and run LightGBM
    row_dict = extract_phiusiil_row(url, PHIUSIIL_STATS, html_text=html_snippet)
    url_df = pd.DataFrame([row_dict])
    ml_pred = int(URL_MODEL.predict(url_df)[0])
    ml_prob = float(URL_MODEL.predict_proba(url_df)[0][1])
    ml_prob_pct = round(ml_prob * 100, 1)

    # Layer 3: Combine Layer 1 + Layer 2 into a final verdict and advice
    guardian = guardian_decide_url(url, intel, ml_prob_pct, feats, use_llm=use_llm)

    # Collect simple human-readable warning signs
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

    if guardian["risk_tier"] == "danger":
        is_malicious = 1
    else:
        is_malicious = 0

    return {
        "url": url,
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": is_malicious,
        "ml_pred": ml_pred,
        "phishing_probability": ml_prob_pct,
        "clues": clues,
        "top_chunks": _top_url_features(row_dict),
        "layer1_intel": intel,
        "layer3_guardian": guardian,
        "features": feats,
    }


@app.route("/")
def home():
    """Serve the clean Landing Hero page."""
    return render_template("index.html")


@app.route("/scanner")
def scanner():
    """Serve the dedicated URL & Email Scanner Workbench page."""
    return render_template("scanner.html")


@app.route("/dashboard")
def dashboard():
    """Serve the dedicated Analytics & Telemetry Dashboard page."""
    return render_template("dashboard.html")


@app.route("/models")
def models_page():
    """Redirect legacy /models route to the merged Dashboard & Models page."""
    return redirect("/dashboard", code=302)


@app.route("/favicon.ico")
def favicon():
    """Serve the browser favicon file."""
    return send_from_directory(ROOT / "frontend" / "assets" / "img", "favicon.ico")


@app.route("/figures/<path:filename>")
def serve_figure(filename):
    """Serve saved evaluation charts from reports/figures/."""
    return send_from_directory(FIG_DIR, filename)


@app.route("/api/metrics")
def api_metrics():
    """Return model evaluation metrics from metrics.json."""
    return jsonify(METRICS)


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    """Handle URL scan requests sent by the frontend."""
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    live_check = bool(data.get("live_check", False))
    use_llm = bool(data.get("use_llm", False))

    if not url:
        return jsonify({"error": "Please enter a URL to scan."}), 400
    if len(url) > 2048:
        return jsonify({"error": "URL is too long (max 2048 characters)."}), 400

    result = predict_single_url(url, live_check=live_check, use_llm=use_llm)
    return jsonify(result)


@app.route("/api/scan-email", methods=["POST"])
def api_scan_email():
    """Handle Email scan requests sent by the frontend."""
    data = request.get_json(silent=True) or {}
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", "")).strip()
    live_check = bool(data.get("live_check", False))
    use_llm = bool(data.get("use_llm", False))

    if len(subject) + len(body) < 10:
        return jsonify({"error": "Please enter at least 10 characters of email text."}), 400

    # Layer 1: Extract up to 5 unique links from the email
    found_links = LINK_PATTERN.findall(subject + " " + body)
    unique_links = []
    for link in found_links:
        clean_link = link.rstrip(".,;:")
        if clean_link not in unique_links:
            unique_links.append(clean_link)
        if len(unique_links) == 5:
            break

    # Layer 2: Predict phishing probability using Linear SVM (TF-IDF + One-Hot urls flag)
    combined = (subject + " " + body[:10000]).strip()
    has_url_flag = "1" if len(found_links) > 0 else "0"
    email_df = pd.DataFrame([{"text_all": combined, "urls": has_url_flag}])
    ml_pred = int(EMAIL_MODEL.predict(email_df)[0])
    ml_prob = float(EMAIL_MODEL.predict_proba(email_df)[0][1])
    ml_prob_pct = round(ml_prob * 100, 1)

    # Scan each extracted link using the PhiUSIIL URL engine
    scanned_links = []
    for link in unique_links:
        scanned_links.append(predict_single_url(link, live_check=live_check, use_llm=False))

    # Layer 3: Final verdict combining email ML score + embedded URL results
    guardian = guardian_decide_email(subject, body, ml_prob_pct, scanned_links, use_llm=use_llm)

    if guardian["risk_tier"] == "danger":
        is_malicious = 1
    else:
        is_malicious = 0

    return jsonify({
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": is_malicious,
        "ml_pred": ml_pred,
        "phishing_probability": ml_prob_pct,
        "top_words": _top_email_words(combined, top_k=6),
        "extracted_urls": scanned_links,
        "layer3_guardian": guardian,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
