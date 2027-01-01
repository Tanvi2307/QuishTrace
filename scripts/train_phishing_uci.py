#!/usr/bin/env python3
"""
Train and compare offline phishing-website classifiers on the UCI Phishing Websites dataset (ARFF).

IMPORTANT: that dataset's 30 features are mostly NOT computable from a URL alone.
Many need the web page's HTML (e.g. Iframe, on_mouseover), WHOIS/DNS/search-engine
lookups (e.g. age_of_domain, web_traffic, Google_Index) or a certificate check.
We must not contact live sites, so we compare models strictly on the 8 URL-only features
that can be derived offline, alongside the 30-feature upper bound (for reference only).

Models compared on the 8 offline URL-only features:
  - LogisticRegression (calibrated baseline)
  - RandomForestClassifier
  - HistGradientBoostingClassifier

Also tunes decision thresholds on the training split (via out-of-fold probabilities)
so we report both the default threshold (0.50) and a low-FPR operating point (target FPR <= 0.05)
and F1-optimal operating point honestly on the held-out 20% test split.

Usage (repo root):
  python scripts/train_phishing_uci.py --arff "data/raw/Training Dataset.arff"

Writes:
  backend/models/uci_url_only_model.joblib
  backend/models/uci_metrics.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

# Derivable from URL text only. (Rules for each are in "Phishing Websites Features.docx".)
URL_ONLY_FEATURES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "HTTPS_token",
]
LABEL = "Result"
PHISHING_VALUE = -1  # in this dataset -1 = phishing, 1 = legitimate


def read_arff(path: str | Path) -> pd.DataFrame:
    names, rows, in_data = [], [], False
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            low = line.lower()
            if low.startswith("@attribute"):
                names.append(line.split()[1])
            elif low.startswith("@data"):
                in_data = True
            elif in_data:
                rows.append([int(x) for x in line.split(",")])
    return pd.DataFrame(rows, columns=names)


def compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float, n_features: int) -> dict:
    pred = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "n_features": n_features,
        "test_rows": int(len(y_true)),
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "confusion": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
    }


def pick_threshold_for_max_fpr(y_true: np.ndarray, probs: np.ndarray, max_fpr: float) -> float:
    best_thr = 0.99
    best_recall = -1.0
    for thr in np.unique(np.round(np.concatenate([probs, [0.5, 0.99]]), 4)):
        pred = (probs >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        if fpr <= max_fpr:
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            if rec > best_recall or (rec == best_recall and thr < best_thr):
                best_recall = rec
                best_thr = float(thr)
    return best_thr


def pick_threshold_for_best_f1(y_true: np.ndarray, probs: np.ndarray) -> float:
    best_thr = 0.5
    best_f1 = -1.0
    for thr in np.linspace(0.05, 0.95, 91):
        pred = (probs >= thr).astype(int)
        score = f1_score(y_true, pred, zero_division=0)
        if score > best_f1:
            best_f1 = float(score)
            best_thr = float(thr)
    return best_thr


def build_candidates(seed: int) -> dict:
    return {
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=1000, random_state=seed),
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=10,
            min_samples_leaf=5,
            random_state=seed,
            n_jobs=-1,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_depth=6,
            learning_rate=0.05,
            max_iter=200,
            random_state=seed,
        ),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arff", default="data/raw/Training Dataset.arff")
    ap.add_argument("--out", default="backend/models")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = read_arff(args.arff)
    missing = [c for c in URL_ONLY_FEATURES + [LABEL] if c not in df.columns]
    if missing:
        raise SystemExit(f"Columns not found in the file: {missing}")
    print(f"rows: {len(df)}, columns: {df.shape[1]}")
    print("class counts (Result):", df[LABEL].value_counts().to_dict())

    y = (df[LABEL] == PHISHING_VALUE).astype(int).to_numpy()  # 1 = phishing
    all_features = [c for c in df.columns if c != LABEL]

    # 30-feature upper bound (NOT usable offline)
    X_all_tr, X_all_te, y_tr, y_te = train_test_split(
        df[all_features], y, test_size=0.2, stratify=y, random_state=args.seed
    )
    all_model = RandomForestClassifier(n_estimators=200, random_state=args.seed, n_jobs=-1)
    all_model.fit(X_all_tr, y_tr)
    all_probs = all_model.predict_proba(X_all_te)[:, 1]
    m_all = compute_metrics(y_te, all_probs, 0.5, len(all_features))

    # Offline 8 URL-only features: compare models using identical split
    X_url_tr, X_url_te, y_tr, y_te = train_test_split(
        df[URL_ONLY_FEATURES], y, test_size=0.2, stratify=y, random_state=args.seed
    )
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=args.seed)

    comparison = {}
    best_name = None
    best_auc = -1.0
    best_model = None
    best_low_fpr_thr = 0.5
    best_f1_thr = 0.5

    for name, candidate in build_candidates(args.seed).items():
        # Out-of-fold probabilities on train split for leak-free threshold selection
        oof_probs = cross_val_predict(candidate, X_url_tr, y_tr, cv=cv, method="predict_proba")[:, 1]
        cv_auc = float(roc_auc_score(y_tr, oof_probs))
        thr_f1 = pick_threshold_for_best_f1(y_tr, oof_probs)
        thr_fpr5 = pick_threshold_for_max_fpr(y_tr, oof_probs, max_fpr=0.05)

        candidate.fit(X_url_tr, y_tr)
        test_probs = candidate.predict_proba(X_url_te)[:, 1]

        m_default = compute_metrics(y_te, test_probs, 0.5, len(URL_ONLY_FEATURES))
        m_f1 = compute_metrics(y_te, test_probs, thr_f1, len(URL_ONLY_FEATURES))
        m_fpr5 = compute_metrics(y_te, test_probs, thr_fpr5, len(URL_ONLY_FEATURES))

        comparison[name] = {
            "cv_roc_auc": round(cv_auc, 4),
            "default_0_50": m_default,
            "best_f1_tuned": m_f1,
            "low_fpr_target_0_05": m_fpr5,
        }

        if cv_auc > best_auc:
            best_auc = cv_auc
            best_name = name
            best_model = candidate
            best_low_fpr_thr = thr_fpr5
            best_f1_thr = thr_f1

    # Also measure unique 8-tuple ambiguity to explain the offline UCI ceiling honestly
    grouped = df.groupby(URL_ONLY_FEATURES)[LABEL].agg(
        count="count",
        phishing_rate=lambda s: float((s == PHISHING_VALUE).mean()),
    )
    mixed_groups = int(((grouped["phishing_rate"] > 0) & (grouped["phishing_rate"] < 1)).sum())
    rows_in_mixed = int(
        grouped.loc[(grouped["phishing_rate"] > 0) & (grouped["phishing_rate"] < 1), "count"].sum()
    )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": best_model,
            "model_name": best_name,
            "model_version": f"uci-url8-{best_name}-v2",
            "features": URL_ONLY_FEATURES,
            "threshold_default": 0.5,
            "threshold_f1": round(float(best_f1_thr), 4),
            "threshold_low_fpr": round(float(best_low_fpr_thr), 4),
        },
        out / "uci_url_only_model.joblib",
    )

    best_entry = comparison[best_name]
    report = {
        "all_30_features_not_usable_offline": m_all,
        "selected_model": best_name,
        "url_only_features": best_entry["default_0_50"],
        "url_only_low_fpr_operating_point": best_entry["low_fpr_target_0_05"],
        "url_only_best_f1_operating_point": best_entry["best_f1_tuned"],
        "model_comparison_url_only": comparison,
        "dataset_ambiguity_analysis": {
            "unique_8_feature_patterns": int(len(grouped)),
            "mixed_label_patterns": mixed_groups,
            "rows_in_mixed_patterns": rows_in_mixed,
            "pct_rows_in_mixed_patterns": round(100.0 * rows_in_mixed / len(df), 2),
            "explanation": (
                "Because 22 of 30 UCI features require HTML/WHOIS/DNS/TLS lookups unavailable offline, "
                "most rows share identical 8-feature URL-only tuples with mixed labels. "
                "In production/demo runtime, QuishTrace fuses this UCI URL-only probability with "
                "lexical URL features, redirect obfuscation checks, and email content cues."
            ),
        },
        "note": "Held-out 20% of the UCI rows. Thresholds tuned strictly via 5-fold CV on train split. NOT the organizers' common test set.",
    }
    (out / "uci_metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nall_30 (upper bound): P={m_all['precision']}  R={m_all['recall']}  FPR={m_all['false_positive_rate']}  AUC={m_all['roc_auc']}")
    print("\n--- Offline 8 URL-only model comparison (held-out 20% test set) ---")
    for name, res in comparison.items():
        d = res["default_0_50"]
        f1m = res["best_f1_tuned"]
        lf = res["low_fpr_target_0_05"]
        mark = " *SELECTED*" if name == best_name else ""
        print(f"\n{name} (CV AUC={res['cv_roc_auc']}){mark}")
        print(f"  default (thr=0.50):   P={d['precision']}  R={d['recall']}  F1={d['f1']}  FPR={d['false_positive_rate']}  AUC={d['roc_auc']}")
        print(f"  best-F1 (thr={f1m['threshold']}):  P={f1m['precision']}  R={f1m['recall']}  F1={f1m['f1']}  FPR={f1m['false_positive_rate']}")
        print(f"  low-FPR (thr={lf['threshold']}):  P={lf['precision']}  R={lf['recall']}  F1={lf['f1']}  FPR={lf['false_positive_rate']}")
    print(f"\nMixed-label 8-tuple rows: {rows_in_mixed}/{len(df)} ({report['dataset_ambiguity_analysis']['pct_rows_in_mixed_patterns']}%)")
    print(f"saved model + metrics to {out}/")


if __name__ == "__main__":
    main()
