"""
src/ml/tune_models.py
Automated hyperparameter fine-tuning (GridSearchCV, 3-fold CV, scoring='f1')
for BOTH winning CyberShield-AI models on the FULL training sets:
  1. URL Winner   : LightGBM on PhiUSIIL (188,296 train / 47,074 test)
  2. Email Winner : LinearSVC (+ CalibratedClassifierCV) on Emails (160,349 train / 40,088 test)

Compares Before Tuning (fixed baseline) vs. After Tuning on the unseen X_test.
Saves the tuned model ONLY when it improves or matches the baseline test score.
Updates output/ml_data/metrics.json with exact tuning results and best_params_.
Run with: python src/ml/tune_models.py
"""

import json
import time
import warnings
from pathlib import Path

import joblib
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GridSearchCV, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC

warnings.filterwarnings("ignore")

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "output" / "ml_data"
URL_DATA = ROOT / "output" / "urls_phiusiil_clean.csv"
EMAIL_DATA = ROOT / "output" / "emails_clean.csv"
METRICS_PATH = ML_DIR / "metrics.json"

URL_DROP_COLS = ["FILENAME", "URL", "Domain", "Title", "label", "URLSimilarityIndex"]
URL_CAT_COLS = ["TLD"]


def score_model(clf, X_test_vec, y_test):
    """Compute exact test metrics and confusion matrix."""
    preds = clf.predict(X_test_vec)
    probs = clf.predict_proba(X_test_vec)[:, 1]
    return {
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds)), 4),
        "recall": round(float(recall_score(y_test, preds)), 4),
        "f1": round(float(f1_score(y_test, preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "confusion_matrix": confusion_matrix(y_test, preds).tolist(),
    }


def _drop_cm(score_dict):
    """Return a copy of the metrics dictionary without the confusion matrix."""
    clean = dict(score_dict)
    clean.pop("confusion_matrix", None)
    return clean


def tune_url_lightgbm():
    # run GridSearchCV on PhiUSIIL LightGBM using only X_train
    print("1. Fine-tuning URL model (LightGBM on full PhiUSIIL)...", flush=True)
    t0 = time.perf_counter()

    df = pd.read_csv(URL_DATA)
    y = df["is_malicious"].astype(int)
    X = df.drop(columns=URL_DROP_COLS + ["is_malicious"])
    num_cols = [c for c in X.columns if c not in URL_CAT_COLS]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), URL_CAT_COLS),
        ]
    )
    X_train_vec = preprocessor.fit_transform(X_train)
    X_test_vec = preprocessor.transform(X_test)

    # Baseline (previously fixed hyperparameters)
    base_params = {"n_estimators": 150, "num_leaves": 31, "learning_rate": 0.1}
    base_clf = LGBMClassifier(**base_params, n_jobs=-1, random_state=42, verbose=-1)
    base_clf.fit(X_train_vec, y_train)
    base_scores = score_model(base_clf, X_test_vec, y_test)
    print(f"Before tuning {base_params} -> Acc={base_scores['accuracy']} | F1={base_scores['f1']} | AUC={base_scores['roc_auc']}", flush=True)

    # GridSearchCV (8 combinations x 3 folds = 24 fits)
    param_grid = {
        "n_estimators": [150, 250],
        "num_leaves": [31, 63],
        "learning_rate": [0.05, 0.1],
    }
    search = GridSearchCV(
        LGBMClassifier(n_jobs=-1, random_state=42, verbose=-1),
        param_grid=param_grid,
        scoring="f1",
        cv=3,
        n_jobs=1,
    )
    search.fit(X_train_vec, y_train)
    best_params = dict(search.best_params_)
    best_clf = search.best_estimator_
    tuned_scores = score_model(best_clf, X_test_vec, y_test)
    elapsed = round(time.perf_counter() - t0, 1)

    print(f"Best CV F1: {round(float(search.best_score_), 4)} | Best params: {best_params}", flush=True)
    print(f"After tuning  {best_params} -> Acc={tuned_scores['accuracy']} | F1={tuned_scores['f1']} | AUC={tuned_scores['roc_auc']}", flush=True)
    print(f"URL tuning time: {elapsed}s", flush=True)

    replaced = False
    if (tuned_scores["f1"], tuned_scores["accuracy"]) >= (base_scores["f1"], base_scores["accuracy"]):
        best_pipeline = Pipeline([("preprocess", preprocessor), ("clf", best_clf)])
        joblib.dump(best_pipeline, ML_DIR / "url_model_phiusiil.pkl")
        replaced = True
        print("Saved fine-tuned model -> output/ml_data/url_model_phiusiil.pkl", flush=True)
    else:
        print("Kept baseline model (tuned score did not beat baseline).", flush=True)

    return {
        "method": "GridSearchCV (cv=3, scoring='f1')",
        "param_grid": param_grid,
        "best_params": best_params,
        "best_cv_f1": round(float(search.best_score_), 4),
        "before_tuning": _drop_cm(base_scores),
        "after_tuning": _drop_cm(tuned_scores),
        "replaced_saved_model": replaced,
        "elapsed_seconds": elapsed,
        "active_confusion_matrix": tuned_scores["confusion_matrix"] if replaced else base_scores["confusion_matrix"],
    }


def tune_email_svm():
    # run GridSearchCV on Email LinearSVC using only X_train, then calibrate probabilities
    print("\n2. Fine-tuning Email model (Linear SVM on full 200k emails)...", flush=True)
    t0 = time.perf_counter()

    df = pd.read_csv(EMAIL_DATA, usecols=["subject", "text", "urls", "label"], keep_default_na=False)
    df["text_all"] = (
        df["subject"].astype(str) + " " + df["text"].astype(str).str.slice(0, 10000)
    ).str.strip()
    df["urls"] = df["urls"].astype(str)

    X = df[["text_all", "urls"]]
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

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

    # Baseline (previously fixed C=1.0)
    base_clf = CalibratedClassifierCV(
        LinearSVC(C=1.0, class_weight="balanced", random_state=42), cv=3
    )
    base_clf.fit(X_train_vec, y_train)
    base_scores = score_model(base_clf, X_test_vec, y_test)
    print(f"Before tuning {{'C': 1.0}} -> Acc={base_scores['accuracy']} | F1={base_scores['f1']} | AUC={base_scores['roc_auc']}", flush=True)

    # GridSearchCV on C (4 combinations x 3 folds = 12 fits)
    param_grid = {"C": [0.2, 0.5, 1.0, 2.0]}
    search = GridSearchCV(
        LinearSVC(class_weight="balanced", random_state=42),
        param_grid=param_grid,
        scoring="f1",
        cv=3,
        n_jobs=-1,
    )
    search.fit(X_train_vec, y_train)
    best_params = dict(search.best_params_)

    # Wrap the tuned LinearSVC in CalibratedClassifierCV so we get 0%–100% probabilities
    tuned_clf = CalibratedClassifierCV(
        LinearSVC(C=best_params["C"], class_weight="balanced", random_state=42), cv=3
    )
    tuned_clf.fit(X_train_vec, y_train)
    tuned_scores = score_model(tuned_clf, X_test_vec, y_test)
    elapsed = round(time.perf_counter() - t0, 1)

    print(f"Best CV F1: {round(float(search.best_score_), 4)} | Best params: {best_params}", flush=True)
    print(f"After tuning  {best_params} -> Acc={tuned_scores['accuracy']} | F1={tuned_scores['f1']} | AUC={tuned_scores['roc_auc']}", flush=True)
    print(f"Email tuning time: {elapsed}s", flush=True)

    replaced = False
    if (tuned_scores["f1"], tuned_scores["accuracy"]) >= (base_scores["f1"], base_scores["accuracy"]):
        best_pipeline = Pipeline([("preprocess", preprocessor), ("clf", tuned_clf)])
        joblib.dump(best_pipeline, ML_DIR / "email_model_ohe.pkl")
        replaced = True
        print("Saved fine-tuned model -> output/ml_data/email_model_ohe.pkl", flush=True)
    else:
        print("Kept baseline model (tuned score did not beat baseline).", flush=True)

    return {
        "method": "GridSearchCV (cv=3, scoring='f1')",
        "param_grid": param_grid,
        "best_params": best_params,
        "best_cv_f1": round(float(search.best_score_), 4),
        "before_tuning": _drop_cm(base_scores),
        "after_tuning": _drop_cm(tuned_scores),
        "replaced_saved_model": replaced,
        "elapsed_seconds": elapsed,
        "active_confusion_matrix": tuned_scores["confusion_matrix"] if replaced else base_scores["confusion_matrix"],
    }


def main():
    url_tune = tune_url_lightgbm()
    email_tune = tune_email_svm()

    metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8")) if METRICS_PATH.exists() else {}

    if "url" in metrics:
        metrics["url"]["hyperparameter_tuning"] = {
            k: v for k, v in url_tune.items() if k != "active_confusion_matrix"
        }
        if url_tune["replaced_saved_model"]:
            metrics["url"]["best_accuracy"] = url_tune["after_tuning"]["accuracy"]
            metrics["url"]["best_confusion_matrix"] = url_tune["active_confusion_matrix"]

    if "email" in metrics:
        metrics["email"]["hyperparameter_tuning"] = {
            k: v for k, v in email_tune.items() if k != "active_confusion_matrix"
        }
        if email_tune["replaced_saved_model"]:
            metrics["email"]["best_accuracy"] = email_tune["after_tuning"]["accuracy"]
            metrics["email"]["best_confusion_matrix"] = email_tune["active_confusion_matrix"]

    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print("\nUpdated output/ml_data/metrics.json with exact tuning results.", flush=True)


if __name__ == "__main__":
    main()
