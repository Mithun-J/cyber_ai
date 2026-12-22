"""
src/ml/train_url.py
Train and compare 4 ML algorithms on Merged Binary URLs (PhiUSIIL + MURL V2).
  - 3 basic DSA models: Multinomial Naive Bayes, Logistic Regression, Decision Tree
  - Best model: XGBoost
Saves ONLY the winning model to output/ml_data/url_model.pkl.
"""

import json
import warnings
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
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
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from url_features import normalize_url

# Hide harmless library warnings so terminal output stays clean
warnings.filterwarnings("ignore")

# Project folders (ROOT points to CyberShield-AI/)
ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "output" / "urls_merged_binary_clean.csv"
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"
ML_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)

# 18 unseen real-world URLs (0 = Safe, 1 = Phishing)
# We use these to test which model works best on real websites
REAL_TESTS = [
    ("https://google.com", 0),
    ("https://www.google.com/search?q=python", 0),
    ("https://github.com/Mithun-J/cyber_ai", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
    ("https://www.linkedin.com/in/someone", 0),
    ("https://www.instagram.com/", 0),
    ("https://www.amazon.in/", 0),
    ("https://www.microsoft.com/en-in", 0),
    ("https://stackoverflow.com/questions", 0),
    ("https://www.python.org/downloads/", 0),
    ("https://ictkerala.org/", 0),
    ("https://openai.com/", 0),
    ("http://192.168.1.10/bank/verify-login.php", 1),
    ("http://secure-paypal-login-verify.xyz/signin?id=88412", 1),
    ("http://sbi-kyc-update-account.tk/verify", 1),
    ("http://amaz0n-free-gift-claim.top/login", 1),
    ("http://netflix-billing-suspended-update.ml/confirm", 1),
    ("http://microsoft365-password-reset-verify.gq/auth", 1),
]


def main():
    # Step 1: Load the cleaned URL dataset
    print("Loading clean Merged Binary URLs (PhiUSIIL + MURL V2)...", flush=True)
    df = pd.read_csv(DATA_PATH, usecols=["url", "is_malicious"])

    # Step 2: Take a balanced 100,000-row sample so training runs quickly
    df_sample, _ = train_test_split(
        df,
        train_size=100000,
        stratify=df["is_malicious"],
        random_state=42,
    )
    print(f"Using balanced sample: {len(df_sample):,} of {len(df):,} URLs", flush=True)

    # Remove http://, https://, www., and trailing '/' from every URL
    X = df_sample["url"].map(normalize_url)
    y = df_sample["is_malicious"].astype(int)

    # Step 3: Split data into 80% training and 20% testing
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train rows: {len(X_train):,} | Test rows: {len(X_test):,}", flush=True)

    # Step 4: Convert URL text into numbers using TF-IDF (3 to 5 letter chunks)
    # Important: fit ONLY on X_train to prevent data leakage from X_test
    tfidf = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=20000,
        sublinear_tf=True,
        min_df=5,
    )
    X_train_vec = tfidf.fit_transform(X_train)
    X_test_vec = tfidf.transform(X_test)

    # Clean and vectorize the 18 real-world test URLs too
    clean_real_urls = []
    for url, label in REAL_TESTS:
        clean_real_urls.append(normalize_url(url))
    real_vec = tfidf.transform(clean_real_urls)

    # Step 5: Create 4 models to compare (3 basic DSA models + XGBoost)
    models = {
        "Multinomial Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=500, class_weight="balanced", random_state=42
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=42
        ),
        "XGBoost": XGBClassifier(
            n_estimators=120,
            max_depth=6,
            learning_rate=0.15,
            tree_method="hist",
            eval_metric="logloss",
            n_jobs=-1,
            random_state=42,
        ),
    }

    # Step 6: Train each model, score it on X_test, and track the best one
    results = []
    best_name = None
    best_clf = None
    best_cm = None
    best_hits = -1
    best_f1 = -1.0

    for name, clf in models.items():
        print(f"Training {name}...", flush=True)
        clf.fit(X_train_vec, y_train)

        # Predict classes (0 or 1) and phishing probabilities (0.0 to 1.0)
        preds = clf.predict(X_test_vec)
        probs = clf.predict_proba(X_test_vec)[:, 1]

        acc = round(float(accuracy_score(y_test, preds)), 4)
        prec = round(float(precision_score(y_test, preds)), 4)
        rec = round(float(recall_score(y_test, preds)), 4)
        f1 = round(float(f1_score(y_test, preds)), 4)
        auc = round(float(roc_auc_score(y_test, probs)), 4)
        cm = confusion_matrix(y_test, preds).tolist()

        # Count how many of the 18 real-world URLs the model predicted correctly
        real_preds = clf.predict(real_vec)
        real_hits = 0
        for predicted_label, test_pair in zip(real_preds, REAL_TESTS):
            expected_label = test_pair[1]
            if int(predicted_label) == expected_label:
                real_hits = real_hits + 1

        results.append({
            "model": name,
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "roc_auc": auc,
            "real_world_hits": f"{real_hits}/{len(REAL_TESTS)}",
        })
        print(f"  -> Acc={acc} | F1={f1} | AUC={auc} | Real={real_hits}/18", flush=True)

        # Pick the model with the most real-world hits (use F1 to break ties)
        is_better = (real_hits > best_hits) or (real_hits == best_hits and f1 > best_f1)
        if is_better:
            best_hits = real_hits
            best_f1 = f1
            best_name = name
            best_clf = clf
            best_cm = cm

    # Step 7: Save the winning pipeline (TF-IDF + model together)
    print(f"\nWinner (URL): {best_name} (Real={best_hits}/18, Test F1={best_f1})", flush=True)
    best_pipeline = Pipeline([("tfidf", tfidf), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "url_model.pkl")

    # Update metrics.json without deleting the Email section
    metrics_path = ML_DIR / "metrics.json"
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    else:
        metrics = {}

    metrics["url"] = {
        "dataset": "Merged Binary URLs (PhiUSIIL + MURL V2, Normalized)",
        "total_rows": int(len(df_sample)),
        "full_dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "num_features": int(X_train_vec.shape[1]),
        "best_model": best_name,
        "best_real_world": f"{best_hits}/{len(REAL_TESTS)}",
        "best_confusion_matrix": best_cm,
        "models": results,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Step 8: Save 3 evaluation charts for the report and website
    sns.set_theme(style="whitegrid")

    # Chart 1: Confusion matrix of the winning model
    plt.figure(figsize=(5.5, 4.2))
    sns.heatmap(
        best_cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Safe (0)", "Malicious (1)"],
        yticklabels=["Safe (0)", "Malicious (1)"],
    )
    plt.title(f"URL Confusion Matrix — {best_name}")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "17_url_confusion_matrix.png", dpi=150)
    plt.close()

    # Chart 2: Side-by-side comparison of all 4 models
    res_df = pd.DataFrame(results)
    res_df.plot(
        x="model",
        y=["accuracy", "precision", "recall", "f1"],
        kind="bar",
        figsize=(8.5, 4.4),
    )
    plt.ylim(0.70, 1.01)
    plt.title("URL Detection — 4-Algorithm Comparison (Merged Normalized)")
    plt.ylabel("Score")
    plt.xticks(rotation=15)
    plt.legend(loc="upper left", bbox_to_anchor=(1.02, 1), frameon=True)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "18_url_model_comparison.png", dpi=150)
    plt.close()

    # Chart 3: Top 12 URL text patterns used by the winning model
    vocab = tfidf.get_feature_names_out()
    scores = None
    xlabel = "Score"
    if hasattr(best_clf, "feature_importances_"):
        scores = best_clf.feature_importances_
        xlabel = "Feature Importance"
    elif hasattr(best_clf, "coef_"):
        scores = best_clf.coef_[0]
        xlabel = "Model Weight"

    if scores is not None:
        top_idx = scores.argsort()[-12:]
        top_series = pd.Series(scores[top_idx], index=vocab[top_idx])
        plt.figure(figsize=(7.5, 4.8))
        top_series.plot(kind="barh", color="teal")
        plt.title(f"Top 12 URL Patterns — {best_name}")
        plt.xlabel(xlabel)
        plt.tight_layout()
        plt.savefig(FIG_DIR / "19_url_feature_importance.png", dpi=150)
        plt.close()

    print("Saved winning url_model.pkl, metrics.json, and URL plots.", flush=True)


if __name__ == "__main__":
    main()
