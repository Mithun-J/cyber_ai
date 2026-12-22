"""
app.py
Simple Flask web server for CyberShield-AI (URL + Email Phishing Detection).
  - Layer 1 (src/ml/url_intel.py): Tranco Top 100k + optional live SSL/RDAP/title check
  - Layer 2 (output/ml_data/*.pkl): Trained ML models (XGBoost URL, Linear SVM Email)
  - Layer 3 (src/ml/guardian_llm.py): Plain-English verdict (Ollama or Rule fallback)
Run with: python app.py
"""

import json
import re
from pathlib import Path

import joblib
from flask import Flask, jsonify, render_template, request, send_from_directory

from src.ml.guardian_llm import guardian_decide_email, guardian_decide_url
from src.ml.url_features import extract_url_features, normalize_url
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

# Load trained ML models and evaluation scores once at startup
URL_MODEL = joblib.load(ML_DIR / "url_model.pkl")
EMAIL_MODEL = joblib.load(ML_DIR / "email_model.pkl")
METRICS = json.loads((ML_DIR / "metrics.json").read_text(encoding="utf-8"))

# Regex pattern to find web links pasted inside an email body
LINK_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)


def _sort_by_strength(item):
    """Sort key: rank words by biggest impact (positive or negative)."""
    return abs(item[0])


def _sort_by_importance(item):
    """Sort key: rank tree features from highest importance to lowest."""
    return item[0]


def _top_features(pipeline, text, top_k=5):
    """Find the top words or URL chunks that influenced the model's prediction."""
    if not hasattr(pipeline, "named_steps"):
        return []

    tfidf = pipeline.named_steps.get("tfidf")
    clf = pipeline.named_steps.get("clf")
    if tfidf is None or clf is None:
        return []

    # Turn the input text into TF-IDF numbers
    vec = tfidf.transform([text])
    row = vec.tocoo()
    vocab = tfidf.get_feature_names_out()

    # Case 1: Linear model with direct weights (like Logistic Regression)
    if hasattr(clf, "coef_"):
        coefs = clf.coef_[0]
        scored = []
        for col, val in zip(row.col, row.data):
            impact = float(val * coefs[col])
            scored.append((impact, str(vocab[col])))
        scored.sort(key=_sort_by_strength, reverse=True)

        output = []
        for score, word in scored[:top_k]:
            direction = "phishing" if score > 0 else "safe"
            output.append({"word": word, "direction": direction})
        return output

    # Case 2: Calibrated Linear SVM (average weights across its CV folds)
    if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
        total_coefs = None
        count = len(clf.calibrated_classifiers_)
        for cc in clf.calibrated_classifiers_:
            if total_coefs is None:
                total_coefs = cc.estimator.coef_[0].copy()
            else:
                total_coefs = total_coefs + cc.estimator.coef_[0]
        coefs = total_coefs / count

        scored = []
        for col, val in zip(row.col, row.data):
            impact = float(val * coefs[col])
            scored.append((impact, str(vocab[col])))
        scored.sort(key=_sort_by_strength, reverse=True)

        output = []
        for score, word in scored[:top_k]:
            direction = "phishing" if score > 0 else "safe"
            output.append({"word": word, "direction": direction})
        return output

    # Case 3: Tree model (like XGBoost) using feature_importances_
    if hasattr(clf, "feature_importances_"):
        importances = clf.feature_importances_
        scored = []
        for col, val in zip(row.col, row.data):
            if importances[col] > 0:
                score = float(val * importances[col])
                scored.append((score, str(vocab[col])))
        scored.sort(key=_sort_by_importance, reverse=True)

        output = []
        for score, word in scored[:top_k]:
            output.append({"word": word, "direction": "phishing"})
        return output

    return []


def predict_single_url(url, live_check=False, use_llm=False):
    """Run all 3 layers (Layer 1 intel + Layer 2 ML + Layer 3 Guardian) on one URL."""
    # Clean the URL and run Layer 1 checks
    norm_u = normalize_url(url)
    intel = inspect_url_intel(url, live_check=live_check)
    feats = extract_url_features(url)

    # Layer 2: Predict phishing probability with the saved XGBoost model
    ml_pred = int(URL_MODEL.predict([norm_u])[0])
    ml_prob = float(URL_MODEL.predict_proba([norm_u])[0][1])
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
        "top_chunks": _top_features(URL_MODEL, norm_u),
        "layer1_intel": intel,
        "layer3_guardian": guardian,
        "features": feats,
    }


@app.route("/")
def home():
    """Serve the main HTML page."""
    return render_template("index.html")


@app.route("/figures/<path:filename>")
def serve_figure(filename):
    """Serve saved Matplotlib evaluation charts from reports/figures/."""
    return send_from_directory(FIG_DIR, filename)


@app.route("/api/metrics")
def api_metrics():
    """Return live model evaluation metrics from metrics.json."""
    return jsonify(METRICS)


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    """Handle URL scan requests sent by the frontend."""
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    live_check = bool(data.get("live_check", False))
    use_llm = bool(data.get("use_llm", False))

    # Basic input validation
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

    # Basic input validation
    if len(subject) + len(body) < 10:
        return jsonify({"error": "Please enter at least 10 characters of email text."}), 400

    # Layer 2: Predict phishing probability with the saved Linear SVM model
    combined = (subject + " " + body[:10000]).strip()
    ml_pred = int(EMAIL_MODEL.predict([combined])[0])
    ml_prob = float(EMAIL_MODEL.predict_proba([combined])[0][1])
    ml_prob_pct = round(ml_prob * 100, 1)

    # Layer 1: Extract up to 5 unique links from the email and scan each one
    found_links = LINK_PATTERN.findall(subject + " " + body)
    unique_links = []
    for link in found_links:
        clean_link = link.rstrip(".,;:")
        if clean_link not in unique_links:
            unique_links.append(clean_link)
        if len(unique_links) == 5:
            break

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
        "top_words": _top_features(EMAIL_MODEL, combined, top_k=6),
        "extracted_urls": scanned_links,
        "layer3_guardian": guardian,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
