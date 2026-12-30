"""CyberShield Flask API. Loads saved models safely and serves pages + scan APIs."""
import hashlib
import io
import json
import math
import threading
import time
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from flask import Flask, jsonify, redirect, render_template, request, send_from_directory

from src.ml.guardian_llm import guardian_decide_email, guardian_decide_url
from src.ml.inputs import LINK_PATTERN, model_features, normalize_url
from src.ml.url_features import url_clues
from src.ml.url_intel import inspect_url_intel

# Project folder paths
ROOT = Path(__file__).resolve().parent
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"

# Create Flask app and point it to frontend/
app = Flask(
    __name__,
    template_folder="frontend",
    static_folder="frontend/assets",
    static_url_path="/assets",
)

# Limit request body size to 128 KiB
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024

# Load saved model metrics and SHA-256 checksums
try:
    METRICS = json.loads((ML_DIR / "metrics.json").read_text(encoding="utf-8"))
    if not isinstance(METRICS, dict):
        METRICS = {}
except (OSError, ValueError):
    METRICS = {}


def load_model(kind, filename):
    """Verify checksum and scikit-learn version before loading a pickle file."""
    try:
        meta = METRICS[kind]
        file_bytes = (ML_DIR / filename).read_bytes()
        file_hash = hashlib.sha256(file_bytes).hexdigest()

        if meta["artifact"] != filename:
            raise ValueError
        if meta["sklearn"] != sklearn.__version__:
            raise ValueError
        if file_hash != meta["sha256"]:
            raise ValueError

        model = joblib.load(io.BytesIO(file_bytes))
        if list(model.classes_) != [0, 1]:
            raise ValueError
        return model
    except Exception:
        app.logger.error("%s model unavailable. Check release files and versions.", kind)
        return None


URL_MODEL = load_model("url", "url_best.pkl")
EMAIL_MODEL = load_model("email", "email_best.pkl")

# Simple in-memory rate limit: max 30 scans per minute per IP
SCAN_LIMITS = {}
LIMIT_LOCK = threading.Lock()


@app.before_request
def limit_scans():
    if request.endpoint not in ("api_scan_url", "api_scan_email"):
        return

    now = time.monotonic()
    client_ip = request.remote_addr
    with LIMIT_LOCK:
        # Remove expired IP entries when the table gets full
        if len(SCAN_LIMITS) >= 4096:
            for ip, (window_start, _) in list(SCAN_LIMITS.items()):
                if now - window_start >= 60:
                    del SCAN_LIMITS[ip]

        window_start, count = SCAN_LIMITS.get(client_ip, (now, 0))
        if now - window_start >= 60:
            window_start, count = now, 0

        if count >= 30 or (len(SCAN_LIMITS) >= 4096 and client_ip not in SCAN_LIMITS):
            return jsonify(error="Scan limit reached. Retry in one minute."), 429, {"Retry-After": "60"}

        SCAN_LIMITS[client_ip] = (window_start, count + 1)


@app.after_request
def private_response(response):
    # Prevent browsers or proxies from caching scan responses
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def oversized(_error):
    return jsonify(error="Request exceeds 128 KiB."), 400


class ModelUnavailable(Exception):
    pass


@app.errorhandler(ModelUnavailable)
def unavailable(_error):
    return jsonify(error="Required classifier unavailable. Check model files or retry later."), 503


def get_phishing_score(model, df):
    """Run model.predict_proba on a single-row DataFrame and return 0-100%."""
    try:
        raw_prob = float(model.predict_proba(df)[0, 1])
        if not math.isfinite(raw_prob) or not (0 <= raw_prob <= 1):
            raise ValueError
        return raw_prob * 100
    except Exception:
        raise ModelUnavailable from None


def read_scan_json(text_fields):
    """Validate incoming JSON object, text fields, and boolean flags."""
    try:
        data = request.get_json(silent=True)
    except RecursionError:
        return None

    if not isinstance(data, dict):
        return None

    for flag in ("live_check", "use_llm"):
        if type(data.get(flag, False)) is not bool:
            return None

    for field in text_fields:
        value = data.get(field, "")
        if not isinstance(value, str):
            return None
        try:
            value.encode("utf-8")
        except UnicodeError:
            return None

    return data


def _sort_by_strength(item):
    """Sort key: rank terms by biggest effect (positive or negative)."""
    return abs(item[0])


@lru_cache(maxsize=2)
def get_feature_names(vectorizer):
    """Cache feature name arrays so repeated scans stay fast."""
    return vectorizer.get_feature_names_out()


def top_email_words(email_text, top_k=6):
    """Return the words that pushed the Email SVM score the most."""
    preprocess = EMAIL_MODEL.named_steps.get("preprocess")
    classifier = EMAIL_MODEL.named_steps.get("clf")
    if preprocess is None or classifier is None:
        return []

    tfidf = preprocess.named_transformers_.get("text")
    folds = getattr(classifier, "calibrated_classifiers_", None)
    if tfidf is None or not folds:
        return []

    # Average linear weights across calibration folds
    coef_sum = None
    for fold in folds:
        if not hasattr(fold.estimator, "coef_"):
            return []
        coef = fold.estimator.coef_[0]
        coef_sum = coef.copy() if coef_sum is None else coef_sum + coef
    avg_coef = coef_sum / len(folds)

    matrix = tfidf.transform([email_text])
    sparse_row = matrix.tocoo()
    names = get_feature_names(tfidf)

    scored = []
    for col_index, value in zip(sparse_row.col, sparse_row.data):
        effect = float(value * avg_coef[col_index])
        scored.append((effect, str(names[col_index])))
    scored.sort(key=_sort_by_strength, reverse=True)

    output = []
    for effect, word in scored[:top_k]:
        direction = "phishing" if effect > 0 else "safe"
        output.append({"word": word, "direction": direction})
    return output


def top_url_chunks(df):
    """Return top URL features (value * weight) before calibration."""
    pipeline = URL_MODEL.estimator.estimator
    classifier = pipeline["classifier"]
    if not hasattr(classifier, "coef_"):
        return []

    encoder = pipeline["features"]
    names = get_feature_names(encoder)
    sparse_row = encoder.transform(df).tocoo()

    terms = []
    for col_index, value in zip(sparse_row.col, sparse_row.data):
        effect = float(value * classifier.coef_[0, col_index])
        clean_name = names[col_index].split("__", 1)[-1]
        terms.append((effect, clean_name))
    terms.sort(key=_sort_by_strength, reverse=True)

    return [
        {
            "word": name,
            "contribution": effect,
            "direction": "phishing" if effect > 0 else "safe",
        }
        for effect, name in terms[:5]
    ]


def scan_single_url(url, live_check=False, use_llm=False, deadline=None):
    """Run Layer 1 intel, Layer 2 URL model, and Layer 3 Guardian rules."""
    url = normalize_url(url)
    if URL_MODEL is None:
        raise ModelUnavailable

    intel = inspect_url_intel(url, live_check, deadline)
    row = model_features(url)
    features = url_clues(url, intel, row)
    df = pd.DataFrame([row])
    ml_score = get_phishing_score(URL_MODEL, df)
    guardian = guardian_decide_url(url, intel, ml_score, features, use_llm=use_llm)

    # Plain-English warning signs shown under Layer 2
    clues = []
    if features["external_redirect"]:
        clues.append("Contains a second URL in the query")
    if features["executable"]:
        clues.append("Path ends in a program or installer extension")
    if features["is_https"] == 0:
        clues.append("Does not use HTTPS encryption")
    if features["is_domain_ip"] == 1:
        clues.append("Uses a raw IP address instead of a domain name")
    if features["url_length"] > 75:
        clues.append(f"Unusually long URL ({features['url_length']} characters)")
    if features["num_subdomains"] >= 2:
        clues.append(f"Multiple subdomains ({features['num_subdomains']})")
    if features["num_digits"] >= 5:
        clues.append(f"Many digits in URL ({features['num_digits']})")
    if features["num_suspicious_words"] > 0:
        clues.append(f"Contains {features['num_suspicious_words']} suspicious keyword(s)")

    return {
        "url": url,
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": int(guardian["risk_tier"] == "danger"),
        "ml_pred": int(ml_score >= 50),
        "model": METRICS["url"]["best_model"],
        "model_version": METRICS["url"]["sha256"][:12],
        "phishing_probability": ml_score,
        "clues": clues,
        "top_chunks": top_url_chunks(df),
        "layer1_intel": intel,
        "layer3_guardian": guardian,
        "features": features,
    }


def extract_email_links(text):
    """Find unique HTTP/WWW links in email text and trim trailing punctuation."""
    links = []
    for match in LINK_PATTERN.findall(text):
        url = match.rstrip(".,;:")
        if url not in links:
            links.append(url)
    return links


# Page routes
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scanner")
def scanner():
    return render_template("scanner.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.route("/team")
def team():
    return render_template("team.html")


@app.route("/models")
def models_page():
    return redirect("/dashboard", code=302)


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(ROOT / "frontend" / "assets" / "img", "favicon.ico")


@app.route("/figures/<path:filename>")
def serve_figure(filename):
    return send_from_directory(FIG_DIR, filename)


# API routes
@app.route("/api/metrics")
def api_metrics():
    if URL_MODEL is None or EMAIL_MODEL is None:
        return jsonify(error="Model release incomplete or mismatched."), 503
    return jsonify(METRICS)


@app.post("/api/scan-url")
def api_scan_url():
    data = read_scan_json(["url"])
    if data is None:
        return jsonify(error="Send a JSON object with a URL string and boolean options."), 400
    try:
        url = normalize_url(data.get("url"))
    except ValueError as err:
        return jsonify(error=str(err)), 400

    result = scan_single_url(
        url,
        live_check=data.get("live_check", False),
        use_llm=data.get("use_llm", False),
    )
    return jsonify(result)


@app.post("/api/scan-email")
def api_scan_email():
    data = read_scan_json(["subject", "body"])
    if data is None:
        return jsonify(error="Send email text as strings and options as booleans."), 400

    subject = data.get("subject", "")
    body = data.get("body", "")
    if len(subject) > 300 or len(body) > 10000:
        return jsonify(error="Subject limit is 300 characters and body limit is 10,000."), 400
    if len(subject.strip()) + len(body.strip()) < 10:
        return jsonify(error="Please enter at least 10 characters of email text."), 400

    email_text = (subject + " " + body).strip()
    links = extract_email_links(email_text)
    df = pd.DataFrame([{"text_all": email_text, "urls": "1" if links else "0"}])
    ml_score = get_phishing_score(EMAIL_MODEL, df)

    # Scan up to 5 embedded links within a shared 4-second budget
    scanned_links = []
    deadline = time.monotonic() + 4
    for raw_link in links[:5]:
        try:
            url = normalize_url(raw_link)
        except ValueError:
            continue
        try:
            link_result = scan_single_url(
                url,
                live_check=data.get("live_check", False),
                deadline=deadline,
            )
            scanned_links.append(link_result)
        except ModelUnavailable:
            # Keep the email score and note unassessed links
            break

    skipped = len(links) - len(scanned_links)
    guardian = guardian_decide_email(
        subject,
        body,
        ml_score,
        scanned_links,
        data.get("use_llm", False),
        skipped,
    )
    return jsonify(
        prediction=guardian["verdict"],
        risk_tier=guardian["risk_tier"],
        is_malicious=int(guardian["risk_tier"] == "danger"),
        ml_pred=int(ml_score >= 50),
        model=METRICS["email"]["best_model"],
        model_version=METRICS["email"]["sha256"][:12],
        phishing_probability=ml_score,
        top_words=top_email_words(email_text),
        extracted_urls=scanned_links,
        skipped_links=skipped,
        layer3_guardian=guardian,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
