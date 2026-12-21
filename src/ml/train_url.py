"""
src/ml/train_url.py
Train and compare 3 binary URL phishing/malicious classifiers on MURL V2 (urls_murl_clean.csv).

Why MURL V2 (normalized) instead of raw PhiUSIIL URL strings?
  In PhiUSIIL, 100% of Safe URLs start with "https://www." and have zero paths,
  so raw models cheat (~99.8%) and wrongly flag real links like "https://google.com".
  MURL V2 contains real benign URLs with paths and no "www.". Stripping scheme/"www."
  before character n-gram TF-IDF forces the model to learn genuine URL patterns.
"""

import json
import sys
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "ml"))
from url_features import normalize_url

DATA_PATH = ROOT / "output" / "urls_murl_clean.csv"
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"
ML_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("Loading clean MURL V2 URLs...", flush=True)
    df = pd.read_csv(DATA_PATH, usecols=["url", "is_malicious"])
    # Stratified 250,000-row subset keeps training fast (~1 min) and preserves exact class ratio
    df_sample, _ = train_test_split(
        df, train_size=250000, stratify=df["is_malicious"], random_state=42
    )
    X = df_sample["url"].map(normalize_url)
    y = df_sample["is_malicious"].astype(int)
    print(f"Using stratified sample: {len(df_sample):,} of {len(df):,} URLs", flush=True)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train: {len(X_train):,} | Test: {len(X_test):,}", flush=True)

    print("Fitting character n-gram TF-IDF once on X_train...", flush=True)
    tfidf = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=30000,
        sublinear_tf=True,
        min_df=5,
    )
    X_train_vec = tfidf.fit_transform(X_train)
    X_test_vec = tfidf.transform(X_test)
    print(f"TF-IDF matrix ready: {X_train_vec.shape}", flush=True)

    models = {
        "Multinomial Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=500, class_weight="balanced", random_state=42
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", random_state=42), cv=3
        ),
    }

    results = []
    best_name, best_clf, best_f1, best_cm = None, None, -1.0, None

    for name, clf in models.items():
        print(f"Training {name}...", flush=True)
        clf.fit(X_train_vec, y_train)
        preds = clf.predict(X_test_vec)
        probs = clf.predict_proba(X_test_vec)[:, 1]

        acc = round(float(accuracy_score(y_test, preds)), 4)
        prec = round(float(precision_score(y_test, preds)), 4)
        rec = round(float(recall_score(y_test, preds)), 4)
        f1 = round(float(f1_score(y_test, preds)), 4)
        auc = round(float(roc_auc_score(y_test, probs)), 4)
        cm = confusion_matrix(y_test, preds).tolist()

        results.append({
            "model": name,
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "roc_auc": auc,
        })
        print(f"  -> Acc={acc} | Prec={prec} | Rec={rec} | F1={f1} | AUC={auc}", flush=True)

        if f1 > best_f1:
            best_name, best_clf, best_f1, best_cm = name, clf, f1, cm

    print(f"\nWinner (URL): {best_name} (F1 = {best_f1})", flush=True)
    best_pipeline = Pipeline([("tfidf", tfidf), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "url_model.pkl")

    # Update metrics.json cleanly
    metrics_path = ML_DIR / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}
    metrics["url"] = {
        "dataset": "MURL V2 Malicious URL Dataset (Normalized)",
        "total_rows": int(len(df_sample)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "num_features": int(X_train_vec.shape[1]),
        "best_model": best_name,
        "best_confusion_matrix": best_cm,
        "models": results,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Plot 1: Confusion Matrix
    sns.set_theme(style="whitegrid")
    plt.figure(figsize=(5.5, 4.2))
    sns.heatmap(
        best_cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=["Safe (0)", "Malicious (1)"],
        yticklabels=["Safe (0)", "Malicious (1)"],
    )
    plt.title(f"URL Confusion Matrix — {best_name}")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "17_url_confusion_matrix.png", dpi=150)
    plt.close()

    # Plot 2: Model Comparison
    res_df = pd.DataFrame(results)
    res_df.plot(x="model", y=["accuracy", "precision", "recall", "f1"], kind="bar", figsize=(7.5, 4.2))
    plt.ylim(0.75, 1.01)
    plt.title("URL Detection Model Comparison (Normalized Test Set)")
    plt.ylabel("Score")
    plt.xticks(rotation=12)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "18_url_model_comparison.png", dpi=150)
    plt.close()

    # Plot 3: Top suspicious char n-gram patterns from winning linear model
    if hasattr(best_clf, "coef_"):
        coefs = best_clf.coef_[0]
    elif hasattr(best_clf, "calibrated_classifiers_") and best_clf.calibrated_classifiers_:
        coefs = sum(cc.estimator.coef_[0] for cc in best_clf.calibrated_classifiers_) / len(best_clf.calibrated_classifiers_)
    else:
        coefs = None

    if coefs is not None:
        vocab = tfidf.get_feature_names_out()
        top_idx = coefs.argsort()[-12:]
        top_series = pd.Series(coefs[top_idx], index=vocab[top_idx])
        plt.figure(figsize=(7.5, 4.8))
        top_series.plot(kind="barh", color="crimson")
        plt.title(f"Top 12 Malicious URL Patterns — {best_name}")
        plt.xlabel("Model Weight (Higher = Stronger Malicious Signal)")
        plt.tight_layout()
        plt.savefig(FIG_DIR / "19_url_feature_importance.png", dpi=150)
        plt.close()

    print("Saved generalized url_model.pkl, metrics.json, and URL plots.", flush=True)


if __name__ == "__main__":
    main()
