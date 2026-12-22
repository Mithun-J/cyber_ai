"""
src/ml/train_email.py
Train and compare 4 ML algorithms on Seven Phishing Email Datasets (200,437 rows).
  - 3 basic DSA models: Multinomial Naive Bayes, Logistic Regression, Decision Tree
  - Best model: Linear SVM (Calibrated)
Saves ONLY the winning model to output/ml_data/email_model.pkl.
"""

import json
import warnings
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
from sklearn.tree import DecisionTreeClassifier

# Hide harmless library warnings so terminal output stays clean
warnings.filterwarnings("ignore")

# Project folders (ROOT points to CyberShield-AI/)
ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "output" / "emails_clean.csv"
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"
ML_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)


def main():
    # Step 1: Load the cleaned Email dataset
    # keep_default_na=False keeps empty subjects as "" instead of NaN
    print("Loading clean Email dataset...", flush=True)
    df = pd.read_csv(DATA_PATH, usecols=["subject", "text", "label"], keep_default_na=False)
    print("Shape:", df.shape, flush=True)

    # Combine email subject + first 10,000 characters of the body
    X = (df["subject"].astype(str) + " " + df["text"].astype(str).str.slice(0, 10000)).str.strip()
    y = df["label"].astype(int)

    # Step 2: Split data into 80% training and 20% testing
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train rows: {len(X_train):,} | Test rows: {len(X_test):,}", flush=True)

    # Step 3: Convert email words into numbers using TF-IDF
    # Important: fit ONLY on X_train to prevent data leakage from X_test
    print("Fitting TF-IDF vectorizer on X_train...", flush=True)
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

    # Step 4: Create 4 models to compare (3 basic DSA models + Linear SVM)
    # CalibratedClassifierCV gives LinearSVC probability scores (0% to 100%)
    models = {
        "Multinomial Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=42
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", random_state=42), cv=3
        ),
    }

    # Step 5: Train each model, score it on X_test, and track the best one
    results = []
    best_name = None
    best_clf = None
    best_cm = None
    best_f1 = -1.0

    for name, clf in models.items():
        print(f"Training {name}...", flush=True)
        clf.fit(X_train_vec, y_train)

        # Predict classes (0 = Safe, 1 = Phishing/Spam) and probabilities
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

        # Keep the model with the highest F1-score
        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_clf = clf
            best_cm = cm

    # Step 6: Save the winning pipeline (TF-IDF + model together)
    print(f"\nWinner (Email): {best_name} (F1 = {best_f1})", flush=True)
    best_pipeline = Pipeline([("tfidf", tfidf), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "email_model.pkl")

    # Update metrics.json without deleting the URL section
    metrics_path = ML_DIR / "metrics.json"
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    else:
        metrics = {}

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

    # Step 7: Save 2 evaluation charts for the report and website
    sns.set_theme(style="whitegrid")

    # Chart 1: Confusion matrix of the winning model
    plt.figure(figsize=(5.5, 4.2))
    sns.heatmap(
        best_cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Safe (0)", "Phishing/Spam (1)"],
        yticklabels=["Safe (0)", "Phishing/Spam (1)"],
    )
    plt.title(f"Email Confusion Matrix — {best_name}")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "20_email_confusion_matrix.png", dpi=150)
    plt.close()

    # Chart 2: Side-by-side comparison of all 4 models
    res_df = pd.DataFrame(results)
    res_df.plot(
        x="model",
        y=["accuracy", "precision", "recall", "f1"],
        kind="bar",
        figsize=(8.5, 4.4),
    )
    plt.ylim(0.85, 1.01)
    plt.title("Email Phishing — 4-Algorithm Comparison (Test Set)")
    plt.ylabel("Score")
    plt.xticks(rotation=15)
    plt.legend(loc="upper left", bbox_to_anchor=(1.02, 1), frameon=True)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "21_email_model_comparison.png", dpi=150)
    plt.close()

    print("Saved winning email_model.pkl, metrics.json, and Email plots.", flush=True)


if __name__ == "__main__":
    main()
