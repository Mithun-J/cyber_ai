"""CyberShield Flask API. Load release artifacts independently and fail closed."""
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

app.config["MAX_CONTENT_LENGTH"] = 128 * 1024
try:
    METRICS = json.loads((ML_DIR / "release.json").read_text(encoding="utf-8"))
    if not isinstance(METRICS, dict):
        METRICS = {}
except (OSError, ValueError):
    METRICS = {}


def load_model(kind, filename):
    try:
        metadata = METRICS[kind]
        blob = (ML_DIR / filename).read_bytes()
        if (metadata["artifact"] != filename or metadata["sklearn"] != sklearn.__version__
                or hashlib.sha256(blob).hexdigest() != metadata["sha256"]):
            raise ValueError
        model = joblib.load(io.BytesIO(blob))
        if list(model.classes_) != [0, 1]:
            raise ValueError
        return model
    except Exception:
        app.logger.error("%s model unavailable. Check release files and versions.", kind)
        return None


URL_MODEL = load_model("url", "url_best.pkl")
EMAIL_MODEL = load_model("email", "email_model_ohe.pkl")
LIMITS = {}
LIMIT_LOCK = threading.Lock()


@app.before_request
def limit_scans():
    if request.endpoint not in ("api_scan_url", "api_scan_email"):
        return
    now = time.monotonic()
    key = request.remote_addr
    with LIMIT_LOCK:
        if len(LIMITS) >= 4096:
            for addr, (start, _) in list(LIMITS.items()):
                if now - start >= 60:
                    del LIMITS[addr]
        start, count = LIMITS.get(key, (now, 0))
        if now - start >= 60:
            start, count = now, 0
        if count >= 30 or (len(LIMITS) >= 4096 and key not in LIMITS):
            return jsonify(error="Scan limit reached. Retry in one minute."), 429, {"Retry-After": "60"}
        LIMITS[key] = (start, count+1)


@app.after_request
def private_response(response):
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


def probability(model, values):
    try:
        score = float(model.predict_proba(values)[0, 1])
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError
        return score * 100
    except Exception:
        raise ModelUnavailable from None


def scan_input(fields):
    try:
        data = request.get_json(silent=True)
    except RecursionError:
        return None
    if (not isinstance(data, dict)
            or any(type(data.get(k, False)) is not bool for k in ("live_check", "use_llm"))
            or any(not isinstance(data.get(k, ""), str) for k in fields)):
        return None
    try:
        for field in fields:
            data.get(field, "").encode("utf-8")
    except UnicodeError:
        return None
    return data


def _sort_by_strength(item):
    """Sort key: rank words by biggest impact (positive or negative)."""
    return abs(item[0])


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
        if not hasattr(cc.estimator, "coef_"):
            return []
        coef = cc.estimator.coef_[0]
        total_coefs = coef.copy() if total_coefs is None else total_coefs + coef
    avg_coefs = total_coefs / count

    vec = tfidf.transform([combined_text])
    row = vec.tocoo()
    vocab = vocabulary(tfidf)

    scored = []
    for col, val in zip(row.col, row.data):
        scored.append((float(val * avg_coefs[col]), str(vocab[col])))
    scored.sort(key=_sort_by_strength, reverse=True)

    output = []
    for score, word in scored[:top_k]:
        direction = "phishing" if score > 0 else "safe"
        output.append({"word": word, "direction": direction})
    return output


@lru_cache(maxsize=2)
def vocabulary(vectorizer):
    return vectorizer.get_feature_names_out()


def url_contributions(frame):
    """Feature value times coefficient gives a contribution before calibration."""
    pipeline = URL_MODEL.estimator.estimator
    classifier = pipeline["classifier"]
    if not hasattr(classifier, "coef_"):
        return []
    encoder = pipeline["features"]
    names = vocabulary(encoder)
    values = encoder.transform(frame).tocoo()
    terms = []
    for column, value in zip(values.col, values.data):
        effect = float(value * classifier.coef_[0, column])
        name = names[column].split("__", 1)[-1]
        terms.append((effect, name))
    terms.sort(key=_sort_by_strength, reverse=True)
    return [dict(word=name, contribution=effect, direction="phishing" if effect > 0 else "safe")
            for effect, name in terms[:5]]


def predict_single_url(url, live_check=False, use_llm=False, deadline=None):
    url = normalize_url(url)
    if URL_MODEL is None:
        raise ModelUnavailable
    intel = inspect_url_intel(url, live_check, deadline)
    row = model_features(url)
    feats = url_clues(url, intel, row)
    frame = pd.DataFrame([row])
    ml_prob_pct = probability(URL_MODEL, frame)
    guardian = guardian_decide_url(url, intel, ml_prob_pct, feats, use_llm=use_llm)

    # Collect simple human-readable warning signs
    clues = []
    if feats["external_redirect"]:
        clues.append("Contains a second URL in the query")
    if feats["executable"]:
        clues.append("Path ends in a program or installer extension")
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

    return {
        "url": url,
        "prediction": guardian["verdict"],
        "risk_tier": guardian["risk_tier"],
        "is_malicious": int(guardian["risk_tier"] == "danger"),
        "ml_pred": int(ml_prob_pct >= 50),
        "model": METRICS["url"]["best_model"],
        "model_version": METRICS["url"]["sha256"][:12],
        "phishing_probability": ml_prob_pct,
        "clues": clues,
        "top_chunks": url_contributions(frame),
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


@app.route("/team")
def team():
    """Serve the Creators / Team page."""
    return render_template("team.html")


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
    """Return model evaluation metrics from release.json."""
    if URL_MODEL is None or EMAIL_MODEL is None:
        return jsonify(error="Model release incomplete or mismatched."), 503
    return jsonify(METRICS)


@app.post("/api/scan-url")
def api_scan_url():
    data = scan_input(["url"])
    if data is None:
        return jsonify(error="Send a JSON object with a URL string and boolean options."), 400
    try:
        url = normalize_url(data.get("url"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    result = predict_single_url(
        url,
        live_check=data.get("live_check", False),
        use_llm=data.get("use_llm", False),
    )
    return jsonify(result)


def email_links(text):
    """Remove trailing punctuation and keep the first copy of each link."""
    links = []
    for match in LINK_PATTERN.findall(text):
        url = match.rstrip(".,;:")
        if url not in links:
            links.append(url)
    return links


@app.post("/api/scan-email")
def api_scan_email():
    data = scan_input(["subject", "body"])
    if data is None:
        return jsonify(error="Send email text as strings and options as booleans."), 400
    subject, body = data.get("subject", ""), data.get("body", "")
    if len(subject) > 300 or len(body) > 10000:
        return jsonify(error="Subject limit is 300 characters and body limit is 10,000."), 400
    if len(subject.strip()) + len(body.strip()) < 10:
        return jsonify(error="Please enter at least 10 characters of email text."), 400

    combined = (subject + " " + body).strip()
    links = email_links(combined)
    frame = pd.DataFrame([{"text_all": combined, "urls": "1" if links else "0"}])
    score = probability(EMAIL_MODEL, frame)
    scanned = []
    deadline = time.monotonic() + 4
    for link in links[:5]:
        try:
            url = normalize_url(link)
        except ValueError:
            continue
        try:
            result = predict_single_url(
                url,
                live_check=data.get("live_check", False),
                deadline=deadline,
            )
            scanned.append(result)
        except ModelUnavailable:
            # Retain the email score and warn about unassessed links.
            break
    skipped = len(links) - len(scanned)
    guardian = guardian_decide_email(subject, body, score, scanned, data.get("use_llm", False), skipped)
    return jsonify(prediction=guardian["verdict"], risk_tier=guardian["risk_tier"],
                   is_malicious=int(guardian["risk_tier"] == "danger"), ml_pred=int(score >= 50),
                   model=METRICS["email"]["best_model"], model_version=METRICS["email"]["sha256"][:12],
                   phishing_probability=score, top_words=_top_email_words(combined),
                   extracted_urls=scanned, skipped_links=skipped, layer3_guardian=guardian)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
