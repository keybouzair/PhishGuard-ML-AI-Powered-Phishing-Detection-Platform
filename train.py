"""Project trainer for PhishGuard URL classifier (and optional text model).

What this script does:
1) Loads dataset/raw_data.csv (url, label) and optionally dataset/phishing_legit_dataset.csv.
2) Extracts canonical lexical features via ml/feature_pipeline.py.
3) Evaluates with 5-fold StratifiedKFold AND 5-fold StratifiedGroupKFold (grouped by host)
   on the training split to quantify unseen-domain generalization without leakage.
4) Tunes the decision threshold on out-of-fold training predictions ONLY (never on test data).
5) Saves a single unified sklearn Pipeline artifact:
   - model/phishing_pipeline.joblib
   - model/training_report.json
   - model/feature_importance.json
   - model/MODEL_MANIFEST.json
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    auc as sk_auc,
    classification_report,
    precision_recall_curve,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline

from ml.feature_pipeline import FEATURE_NAMES, extract_feature_vector

MODEL_DIR = "model"
RAW_DATASET_PATH = "dataset/raw_data.csv"
PHISHING_TEXT_DATASET_PATH = "dataset/phishing_legit_dataset.csv"

PIPELINE_MODEL_PATH = os.path.join(MODEL_DIR, "phishing_pipeline.joblib")
TEXT_MODEL_PATH = os.path.join(MODEL_DIR, "text_phishing_model.joblib")
TRAINING_REPORT_PATH = os.path.join(MODEL_DIR, "training_report.json")
FEATURE_IMPORTANCE_PATH = os.path.join(MODEL_DIR, "feature_importance.json")
MODEL_MANIFEST_PATH = os.path.join(MODEL_DIR, "MODEL_MANIFEST.json")


@dataclass
class TrainResult:
    accuracy: float
    report: dict
    train_size: int
    test_size: int
    cv_roc_auc: Optional[float] = None
    group_cv_roc_auc: Optional[float] = None
    roc_auc: Optional[float] = None
    pr_auc: Optional[float] = None
    threshold: float = 0.5
    model_name: str = "HistGradientBoostingClassifier"


def normalize_label(value) -> Optional[int]:
    """Map different label styles to 0/1."""
    if pd.isna(value):
        return None

    if isinstance(value, (int, np.integer, float, np.floating)):
        if int(value) in (0, 1):
            return int(value)
        return None

    text = str(value).strip().lower()
    mapping = {
        "0": 0,
        "1": 1,
        "legitimate": 0,
        "safe": 0,
        "benign": 0,
        "phishing": 1,
        "malicious": 1,
        "unsafe": 1,
    }
    return mapping.get(text)


def load_raw_url_dataset(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        return pd.DataFrame(columns=["source", "url", "label"])

    df = pd.read_csv(path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError(f"{path} must contain columns: url, label")

    out = pd.DataFrame(
        {
            "source": "raw_data",
            "url": df["url"].astype(str).str.strip(),
            "label": df["label"].apply(normalize_label),
        }
    )
    return out.dropna(subset=["label"]).copy()


def load_phishing_text_dataset(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        return pd.DataFrame(columns=["source", "text", "label"])

    df = pd.read_csv(path)
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError(f"{path} must contain columns: text, label")

    out = pd.DataFrame(
        {
            "source": "phishing_legit_dataset",
            "text": df["text"].astype(str).str.strip(),
            "label": df["label"].apply(normalize_label),
        }
    )
    return out.dropna(subset=["label"]).copy()


def _extract_host(url: str) -> str:
    return (urlparse(str(url).lower()).hostname or "").strip()


def _tune_threshold_oof(y_true: np.ndarray, oof_proba: np.ndarray, max_fpr: float = 0.05) -> float:
    """Select threshold from out-of-fold training probabilities only (no test leakage)."""
    best_threshold = 0.5
    best_f1 = -1.0
    for t in np.linspace(0.20, 0.85, 66):
        preds = (oof_proba >= t).astype(int)
        tp = int(((preds == 1) & (y_true == 1)).sum())
        fp = int(((preds == 1) & (y_true == 0)).sum())
        fn = int(((preds == 0) & (y_true == 1)).sum())
        tn = int(((preds == 0) & (y_true == 0)).sum())
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        if fpr <= max_fpr and f1 > best_f1:
            best_f1 = f1
            best_threshold = float(t)

    # Fallback: maximize F1 across grid if max_fpr target wasn't met
    if best_f1 < 0:
        for t in np.linspace(0.20, 0.85, 66):
            preds = (oof_proba >= t).astype(int)
            tp = int(((preds == 1) & (y_true == 1)).sum())
            fp = int(((preds == 1) & (y_true == 0)).sum())
            fn = int(((preds == 0) & (y_true == 1)).sum())
            prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
            if f1 > best_f1:
                best_f1 = f1
                best_threshold = float(t)
    return round(best_threshold, 3)


def train_url_model(url_df: pd.DataFrame) -> TrainResult:
    """Train unified URL pipeline with leak-free OOF threshold tuning."""
    clean = url_df.dropna(subset=["url", "label"]).copy()
    clean = clean[clean["url"].str.startswith(("http://", "https://"), na=False)]
    # Deduplicate by normalized URL keeping first consistent label
    clean["norm_url"] = clean["url"].str.lower().str.rstrip("/")
    clean = clean.drop_duplicates(subset=["norm_url"]).drop(columns=["norm_url"])

    if clean.empty:
        raise ValueError("No URL rows available for URL model training.")

    X = pd.DataFrame(
        [extract_feature_vector(u) for u in clean["url"]],
        columns=FEATURE_NAMES,
    )
    y = clean["label"].astype(int).values
    hosts = clean["url"].apply(_extract_host).values

    # Stratified split on held-out test set
    X_train, X_test, y_train, y_test, hosts_train, _ = train_test_split(
        X, y, hosts, test_size=0.2, random_state=42, stratify=y
    )

    def make_pipeline() -> Pipeline:
        return Pipeline(
            [
                (
                    "clf",
                    HistGradientBoostingClassifier(
                        max_iter=250,
                        max_depth=10,
                        learning_rate=0.08,
                        min_samples_leaf=30,
                        l2_regularization=1.0,
                        random_state=42,
                    ),
                )
            ]
        )

    # 1) 5-fold Stratified CV on training set for OOF threshold tuning & AUC
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_proba = cross_val_predict(
        make_pipeline(), X_train, y_train, cv=cv, method="predict_proba", n_jobs=-1
    )[:, 1]
    cv_auc_mean = float(roc_auc_score(y_train, oof_proba))

    # 2) 5-fold StratifiedGroupKFold (grouped by host) to measure unseen-domain generalization
    group_cv_aucs = []
    sgkf = StratifiedGroupKFold(n_splits=5)
    for tr_idx, va_idx in sgkf.split(X_train, y_train, groups=hosts_train):
        m = make_pipeline()
        m.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        p = m.predict_proba(X_train.iloc[va_idx])[:, 1]
        group_cv_aucs.append(roc_auc_score(y_train[va_idx], p))
    group_cv_auc_mean = float(np.mean(group_cv_aucs)) if group_cv_aucs else None

    # 3) Tune decision threshold using OOF training probabilities ONLY
    best_threshold = _tune_threshold_oof(y_train, oof_proba, max_fpr=0.10)

    # 4) Fit final pipeline on full X_train and evaluate ONCE on X_test
    pipeline = make_pipeline()
    pipeline.fit(X_train, y_train)

    y_proba = pipeline.predict_proba(X_test)[:, 1]
    y_pred = (y_proba >= best_threshold).astype(int)

    acc = float(accuracy_score(y_test, y_pred))
    report = classification_report(y_test, y_pred, output_dict=True)
    roc_auc = float(roc_auc_score(y_test, y_proba))
    prec, rec, _ = precision_recall_curve(y_test, y_proba)
    pr_auc = float(sk_auc(rec, prec))

    joblib.dump(
        {
            "pipeline": pipeline,
            "threshold": best_threshold,
            "feature_names": FEATURE_NAMES,
        },
        PIPELINE_MODEL_PATH,
        compress=3,
    )

    # Permutation importance on a bounded sample of X_test for fast transparency
    sample_n = min(10000, len(X_test))
    perm = permutation_importance(
        pipeline,
        X_test.iloc[:sample_n],
        y_test[:sample_n],
        n_repeats=3,
        random_state=42,
        scoring="roc_auc",
        n_jobs=-1,
    )
    fi = {
        name: round(float(imp), 6)
        for name, imp in sorted(
            zip(FEATURE_NAMES, perm.importances_mean), key=lambda x: x[1], reverse=True
        )
    }
    with open(FEATURE_IMPORTANCE_PATH, "w", encoding="utf-8") as f:
        json.dump(fi, f, indent=2)

    return TrainResult(
        accuracy=acc,
        report=report,
        train_size=len(X_train),
        test_size=len(X_test),
        cv_roc_auc=cv_auc_mean,
        group_cv_roc_auc=group_cv_auc_mean,
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        threshold=best_threshold,
    )


def train_text_model(text_df: pd.DataFrame) -> TrainResult:
    """Train auxiliary text model only when text dataset is present."""
    clean = text_df.dropna(subset=["text", "label"]).copy()
    clean = clean[clean["text"].str.len() > 0]
    clean = clean.drop_duplicates(subset=["text", "label"])

    if clean.empty:
        raise ValueError("No text rows available for text model training.")

    X_train, X_test, y_train, y_test = train_test_split(
        clean["text"],
        clean["label"].astype(int),
        test_size=0.2,
        random_state=42,
        stratify=clean["label"].astype(int),
    )

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=2,
        max_features=200000,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = LogisticRegression(
        max_iter=1500,
        solver="liblinear",
        class_weight="balanced",
    )
    model.fit(X_train_vec, y_train)

    y_pred = model.predict(X_test_vec)
    acc = float(accuracy_score(y_test, y_pred))
    report = classification_report(y_test, y_pred, output_dict=True)
    y_proba = model.predict_proba(X_test_vec)[:, 1]
    roc_auc = float(roc_auc_score(y_test, y_proba))

    joblib.dump({"vectorizer": vectorizer, "model": model}, TEXT_MODEL_PATH, compress=3)

    return TrainResult(
        accuracy=acc,
        report=report,
        train_size=X_train_vec.shape[0],
        test_size=X_test_vec.shape[0],
        roc_auc=roc_auc,
        model_name="TfidfVectorizer+LogisticRegression",
    )


def _write_model_manifest() -> None:
    """Write SHA-256 manifest for runtime integrity verification."""
    manifest = {}
    for path in (PIPELINE_MODEL_PATH, TEXT_MODEL_PATH):
        if os.path.exists(path):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            manifest[os.path.basename(path)] = h.hexdigest()
    with open(MODEL_MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)


def main():
    os.makedirs(MODEL_DIR, exist_ok=True)

    print("Loading datasets...")
    raw_df = load_raw_url_dataset(RAW_DATASET_PATH)
    if raw_df.empty:
        raise ValueError(f"No URL rows found in {RAW_DATASET_PATH}. Training cannot proceed.")

    text_df = load_phishing_text_dataset(PHISHING_TEXT_DATASET_PATH)

    print(f"Raw URL rows: {len(raw_df):,}")
    url_result = train_url_model(raw_df)
    print(
        f"URL model ({url_result.model_name}): accuracy={url_result.accuracy:.4f}, "
        f"ROC-AUC={url_result.roc_auc:.4f}, PR-AUC={url_result.pr_auc:.4f}, "
        f"CV-AUC={url_result.cv_roc_auc:.4f}, GroupCV-AUC={url_result.group_cv_roc_auc:.4f}, "
        f"threshold={url_result.threshold:.3f}"
    )

    text_report_block = None
    if not text_df.empty:
        print(f"Training auxiliary text model on {len(text_df):,} rows...")
        text_result = train_text_model(text_df)
        text_report_block = {
            "path": TEXT_MODEL_PATH,
            "model_type": text_result.model_name,
            "accuracy": text_result.accuracy,
            "roc_auc": text_result.roc_auc,
            "train_size": text_result.train_size,
            "test_size": text_result.test_size,
            "report": text_result.report,
        }
    else:
        print(f"Optional text dataset not found ({PHISHING_TEXT_DATASET_PATH}); skipping auxiliary text model.")

    report = {
        "datasets": {
            "raw_data_rows": int(len(raw_df)),
            "phishing_legit_rows": int(len(text_df)),
            "url_class_distribution": {
                str(k): int(v) for k, v in raw_df["label"].value_counts().to_dict().items()
            },
        },
        "url_model": {
            "path": PIPELINE_MODEL_PATH,
            "model_type": url_result.model_name,
            "feature_count": len(FEATURE_NAMES),
            "features": FEATURE_NAMES,
            "accuracy": url_result.accuracy,
            "roc_auc": url_result.roc_auc,
            "pr_auc": url_result.pr_auc,
            "cv_roc_auc": url_result.cv_roc_auc,
            "group_cv_roc_auc": url_result.group_cv_roc_auc,
            "decision_threshold": url_result.threshold,
            "train_size": url_result.train_size,
            "test_size": url_result.test_size,
            "report": url_result.report,
        },
        "text_model": text_report_block,
        "feature_importance_path": FEATURE_IMPORTANCE_PATH,
        "model_manifest_path": MODEL_MANIFEST_PATH,
    }

    with open(TRAINING_REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    _write_model_manifest()
    print(f"Saved: {PIPELINE_MODEL_PATH}, {TRAINING_REPORT_PATH}, {FEATURE_IMPORTANCE_PATH}, {MODEL_MANIFEST_PATH}")


if __name__ == "__main__":
    main()
