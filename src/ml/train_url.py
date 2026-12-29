"""
src/ml/train_url.py
Train and compare 6 main ML algorithms on PhiUSIIL (235,370 rows, 57 columns).
  - Applies OneHotEncoder on categorical column: TLD (695 unique endings)
  - Applies StandardScaler on all 49 valid numeric columns
  - Drops IDs/text (FILENAME, URL, Domain, Title), duplicate label, and target-leakage URLSimilarityIndex
  - Fits preprocessing ONLY on X_train inside a Pipeline (zero data leakage)
  - Also prints a quick URL-lexical-only comparison (without webpage HTML features)
Saves the winning PhiUSIIL pipeline to output/ml_data/url_model_phiusiil.pkl.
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
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

# Hide harmless library warnings so terminal output stays clean
warnings.filterwarnings("ignore")

# Project folders (ROOT points to CyberShield-AI/)
ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "output" / "urls_phiusiil_clean.csv"
ML_DIR = ROOT / "output" / "ml_data"
FIG_DIR = ROOT / "reports" / "figures"
ML_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)

# Columns removed before training:
#   - FILENAME, URL, Domain, Title: unique IDs or raw strings (cannot be scaled)
#   - label: inverse duplicate of our target column is_malicious
#   - URLSimilarityIndex: target leakage (100.0 for ALL 134,850 Safe URLs)
DROP_COLS = ["FILENAME", "URL", "Domain", "Title", "label", "URLSimilarityIndex"]
CAT_COLS = ["TLD"]
TARGET_COL = "is_malicious"

# Subset of features available from the URL string ALONE (no webpage HTML fetching, no IsHTTPS bias)
LEXICAL_ONLY_NUM_COLS = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
]


def main():
    # Step 1: Load the cleaned 57-column PhiUSIIL dataset
    print("Loading PhiUSIIL dataset (57 columns)...", flush=True)
    df = pd.read_csv(DATA_PATH)
    print(f"Loaded shape: {df.shape}", flush=True)

    # Step 2: Separate target (y) and input features (X)
    y = df[TARGET_COL].astype(int)
    X = df.drop(columns=DROP_COLS + [TARGET_COL])

    # Identify all 49 numeric columns automatically (everything except TLD)
    num_cols = []
    for col in X.columns:
        if col not in CAT_COLS:
            num_cols.append(col)

    print(f"Dropped columns ({len(DROP_COLS)}): {DROP_COLS}", flush=True)
    print(f"Categorical column (One-Hot Encoded): {CAT_COLS} ({X['TLD'].nunique()} unique TLDs)", flush=True)
    print(f"Numeric columns (StandardScaled): {len(num_cols)}", flush=True)

    # Step 3: Split into 80% training and 20% testing (stratified keeps class balance)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train rows: {len(X_train):,} | Test rows: {len(X_test):,}", flush=True)

    # Step 4: Build preprocessing step (One-Hot Encoding for TLD + scaling for numbers)
    # Fit ONLY on X_train to prevent data leakage from X_test
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_COLS),
        ]
    )
    X_train_vec = preprocessor.fit_transform(X_train)
    X_test_vec = preprocessor.transform(X_test)
    print(f"Transformed matrix shape after One-Hot Encoding: {X_train_vec.shape}", flush=True)

    # Step 5: Define 6 main classification algorithms
    # (MultinomialNB is omitted here because StandardScaler produces negative values.)
    models = {
        "Logistic Regression": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=42
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=150, max_depth=25, n_jobs=-1, random_state=42
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", random_state=42), cv=3
        ),
        "XGBoost": XGBClassifier(
            n_estimators=150,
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

    # Step 6: Train each model, evaluate on X_test, and pick the best accuracy (tie-break: F1)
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

    # Step 7: Also measure URL-lexical-only performance (20 URL features + One-Hot TLD, no HTML/IsHTTPS)
    # This shows honest accuracy when the website HTML cannot be fetched live
    print("\nRunning URL-lexical-only check (no webpage HTML features, no IsHTTPS)...", flush=True)
    lex_prep = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), LEXICAL_ONLY_NUM_COLS),
            ("cat", OneHotEncoder(handle_unknown="ignore"), CAT_COLS),
        ]
    )
    X_lex_train = lex_prep.fit_transform(X_train[LEXICAL_ONLY_NUM_COLS + CAT_COLS])
    X_lex_test = lex_prep.transform(X_test[LEXICAL_ONLY_NUM_COLS + CAT_COLS])
    lex_xgb = XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.15,
        tree_method="hist",
        eval_metric="logloss",
        n_jobs=-1,
        random_state=42,
    )
    lex_xgb.fit(X_lex_train, y_train)
    lex_preds = lex_xgb.predict(X_lex_test)
    lex_probs = lex_xgb.predict_proba(X_lex_test)[:, 1]
    lex_summary = {
        "model": "XGBoost (URL-only + OHE TLD, no HTML/IsHTTPS)",
        "num_features": int(X_lex_train.shape[1]),
        "accuracy": round(float(accuracy_score(y_test, lex_preds)), 4),
        "precision": round(float(precision_score(y_test, lex_preds)), 4),
        "recall": round(float(recall_score(y_test, lex_preds)), 4),
        "f1": round(float(f1_score(y_test, lex_preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, lex_probs)), 4),
    }
    print(f"  -> URL-only XGBoost: Acc={lex_summary['accuracy']} | F1={lex_summary['f1']} | AUC={lex_summary['roc_auc']}", flush=True)

    # Step 8: Save winning PhiUSIIL pipeline (preprocessor + best model together)
    print(f"\nWinner (URL PhiUSIIL): {best_name} (Acc={best_acc}, F1={best_f1})", flush=True)
    best_pipeline = Pipeline([("preprocess", preprocessor), ("clf", best_clf)])
    joblib.dump(best_pipeline, ML_DIR / "url_model_phiusiil.pkl")

    # Update metrics.json cleanly without deleting the Email section
    metrics_path = ML_DIR / "metrics.json"
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    else:
        metrics = {}

    metrics["url"] = {
        "dataset": "PhiUSIIL Phishing URLs (57 cols -> 49 numeric + OHE TLD)",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "raw_columns": int(df.shape[1]),
        "dropped_columns": DROP_COLS,
        "one_hot_columns": CAT_COLS,
        "num_features": int(X_train_vec.shape[1]),
        "best_model": best_name,
        "best_accuracy": best_acc,
        "best_confusion_matrix": best_cm,
        "models": results,
        "url_lexical_only_check": lex_summary,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Step 9: Save 3 evaluation charts
    FIG_DIR.mkdir(parents=True, exist_ok=True)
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
    plt.title(f"PhiUSIIL URL Confusion Matrix — {best_name}")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "17_url_confusion_matrix.png", dpi=150)
    plt.close()

    # Chart 2: Side-by-side comparison of all 6 algorithms
    res_df = pd.DataFrame(results)
    res_df.plot(
        x="model",
        y=["accuracy", "precision", "recall", "f1"],
        kind="bar",
        figsize=(9.5, 4.6),
    )
    min_score = max(0.0, float(res_df[["accuracy", "precision", "recall", "f1"]].min().min()) - 0.05)
    plt.ylim(round(min_score, 2), 1.01)
    plt.title("PhiUSIIL URL Detection — 6-Algorithm Comparison (One-Hot Encoded)")
    plt.ylabel("Score")
    plt.xticks(rotation=15)
    plt.legend(loc="upper left", bbox_to_anchor=(1.02, 1), frameon=True)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "18_url_model_comparison.png", dpi=150)
    plt.close()

    # Chart 3: Top 12 most important features for the winning model
    feature_names = preprocessor.get_feature_names_out()
    scores = None
    xlabel = "Score"
    if hasattr(best_clf, "feature_importances_"):
        scores = best_clf.feature_importances_
        xlabel = "Feature Importance"
    elif hasattr(best_clf, "coef_"):
        scores = abs(best_clf.coef_[0])
        xlabel = "Absolute Weight"

    if scores is not None:
        top_idx = scores.argsort()[-12:]
        top_series = pd.Series(scores[top_idx], index=feature_names[top_idx])
        plt.figure(figsize=(8.0, 4.8))
        top_series.plot(kind="barh", color="#0b6b5f")
        plt.title(f"Top 12 PhiUSIIL Features — {best_name}")
        plt.xlabel(xlabel)
        plt.tight_layout()
        plt.savefig(FIG_DIR / "19_url_feature_importance.png", dpi=150)
        plt.close()

    print("Saved url_model_phiusiil.pkl, metrics.json, and updated URL plots.", flush=True)


if __name__ == "__main__":
    main()
