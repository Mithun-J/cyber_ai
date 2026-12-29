"""
src/ml/train_email.py
Train and compare 7 main ML algorithms on Seven Phishing Email Datasets (200,437 rows).
  - Applies TfidfVectorizer (20,000 word/phrase features) on subject + email body
  - Applies OneHotEncoder on categorical flag column: urls (0 = no link, 1 = has link)
  - Excludes dataset_name, original_split, and sender to prevent dataset leakage
  - Fits preprocessing ONLY on X_train inside a Pipeline (zero data leakage)
Saves the winning Email pipeline to output/ml_data/email_model_ohe.pkl.
"""

import json
import warnings
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from lightgbm import LGBMClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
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
from sklearn.preprocessing import OneHotEncoder
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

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
    # Note: we do NOT use dataset_name or original_split (avoids dataset leakage)
    print("Loading clean Email dataset...", flush=True)
    df = pd.read_csv(DATA_PATH, usecols=["subject", "text", "urls", "label"], keep_default_na=False)
    print(f"Loaded shape: {df.shape}", flush=True)

    # Combine email subject + first 10,000 characters of body into one text column
    df["text_all"] = (
        df["subject"].astype(str) + " " + df["text"].astype(str).str.slice(0, 10000)
    ).str.strip()
    df["urls"] = df["urls"].astype(str)

    X = df[["text_all", "urls"]]
    y = df["label"].astype(int)

    # Step 2: Split data into 80% training and 20% testing
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train rows: {len(X_train):,} | Test rows: {len(X_test):,}", flush=True)

    # Step 3: Build preprocessing pipeline (TF-IDF for email text + One-Hot Encoding for urls flag)
    # Fit ONLY on X_train to prevent data leakage from X_test
    print("Fitting TF-IDF + OneHotEncoder on X_train...", flush=True)
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "text",
                TfidfVectorizer(
                    max_features=20000,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    stop_words="english",
                    min_df=5,
                ),
                "text_all",
            ),
            ("urls_ohe", OneHotEncoder(handle_unknown="ignore"), ["urls"]),
        ]
    )
    X_train_vec = preprocessor.fit_transform(X_train)
    X_test_vec = preprocessor.transform(X_test)
    print(f"Transformed matrix shape (TF-IDF + OHE urls): {X_train_vec.shape}", flush=True)

    # Step 4: Define 7 main classification algorithms
    models = {
        "Multinomial Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=42
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_depth=30, n_jobs=-1, random_state=42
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

    # Step 5: Train each model, evaluate on X_test, and pick the best accuracy (tie-break: F1)
    results = []
    best_name = None
    best_clf = None
    best_cm = None
    best_acc = -1.0
    best_f1 = -1.0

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

        if acc > best_acc or (acc == best_acc and f1 > best_f1):
            best_acc = acc
            best_f1 = f1
            best_name = name
            best_clf = clf
            best_cm = cm

    # Step 6: Save winning Email pipeline (preprocessor + best model together)
    print(f"\nWinner (Email): {best_name} (Acc={best_acc}, F1={best_f1})", flush=True)
    best_pipeline = Pipeline([("preprocess", preprocessor), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "email_model_ohe.pkl")

    # Update metrics.json cleanly without deleting the URL section
    metrics_path = ML_DIR / "metrics.json"
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    else:
        metrics = {}

    metrics["email"] = {
        "dataset": "Seven Phishing Email Datasets (TF-IDF + OHE urls flag)",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "one_hot_columns": ["urls"],
        "excluded_leakage_columns": ["dataset_name", "original_split", "sender"],
        "num_features": int(X_train_vec.shape[1]),
        "best_model": best_name,
        "best_accuracy": best_acc,
        "best_confusion_matrix": best_cm,
        "models": results,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Step 7: Save 2 evaluation charts
    FIG_DIR.mkdir(parents=True, exist_ok=True)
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

    # Chart 2: Side-by-side comparison of all 7 algorithms
    res_df = pd.DataFrame(results)
    res_df.plot(
        x="model",
        y=["accuracy", "precision", "recall", "f1"],
        kind="bar",
        figsize=(10.0, 4.6),
    )
    min_score = max(0.0, float(res_df[["accuracy", "precision", "recall", "f1"]].min().min()) - 0.05)
    plt.ylim(round(min_score, 2), 1.01)
    plt.title("Email Phishing — 7-Algorithm Comparison (TF-IDF + One-Hot Encoded urls)")
    plt.ylabel("Score")
    plt.xticks(rotation=15)
    plt.legend(loc="upper left", bbox_to_anchor=(1.02, 1), frameon=True)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "21_email_model_comparison.png", dpi=150)
    plt.close()

    print("Saved email_model_ohe.pkl, metrics.json, and updated Email plots.", flush=True)


if __name__ == "__main__":
    main()
