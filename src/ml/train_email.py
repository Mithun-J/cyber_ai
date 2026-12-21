"""
src/ml/train_email.py
Train and compare 5 top ML algorithms on Seven Phishing Email Datasets (200,437 rows).
Fits TF-IDF once on X_train (zero leakage) and saves ONLY the winning model to email_model.pkl.
"""

import json
import warnings
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from lightgbm import LGBMClassifier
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
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "output" / "emails_clean.csv"
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"
ML_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("Loading clean Email dataset...", flush=True)
    df = pd.read_csv(DATA_PATH, usecols=["subject", "text", "label"], keep_default_na=False)
    X = (df["subject"].astype(str) + " " + df["text"].astype(str).str.slice(0, 10000)).str.strip()
    y = df["label"].astype(int)
    print("Shape:", df.shape, flush=True)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train: {len(X_train):,} | Test: {len(X_test):,}", flush=True)

    print("Fitting TF-IDF vectorizer once on X_train...", flush=True)
    tfidf = TfidfVectorizer(
        max_features=20000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        stop_words="english",
        min_df=5,
    )
    X_train_vec = tfidf.fit_transform(X_train)
    X_test_vec = tfidf.transform(X_test)
    print(f"TF-IDF matrix ready: {X_train_vec.shape}", flush=True)

    models = {
        "Multinomial Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", random_state=42), cv=3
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
        "LightGBM": LGBMClassifier(
            n_estimators=150,
            num_leaves=31,
            learning_rate=0.1,
            n_jobs=-1,
            random_state=42,
            verbose=-1,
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

    print(f"\nWinner (Email): {best_name} (F1 = {best_f1})", flush=True)
    best_pipeline = Pipeline([("tfidf", tfidf), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "email_model.pkl")

    metrics_path = ML_DIR / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}
    metrics["email"] = {
        "dataset": "Seven Phishing Email Datasets",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "num_features": int(X_train_vec.shape[1]),
        "best_model": best_name,
        "best_confusion_matrix": best_cm,
        "models": results,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    sns.set_theme(style="whitegrid")
    plt.figure(figsize=(5.5, 4.2))
    sns.heatmap(
        best_cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=["Safe (0)", "Phishing/Spam (1)"],
        yticklabels=["Safe (0)", "Phishing/Spam (1)"],
    )
    plt.title(f"Email Confusion Matrix — {best_name}")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "20_email_confusion_matrix.png", dpi=150)
    plt.close()

    res_df = pd.DataFrame(results)
    res_df.plot(x="model", y=["accuracy", "precision", "recall", "f1"], kind="bar", figsize=(8.5, 4.4))
    plt.ylim(0.85, 1.01)
    plt.title("Email Phishing — 5-Algorithm Comparison (Test Set)")
    plt.ylabel("Score")
    plt.xticks(rotation=15)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "21_email_model_comparison.png", dpi=150)
    plt.close()

    print("Saved winning email_model.pkl, metrics.json, and Email plots.", flush=True)


if __name__ == "__main__":
    main()
