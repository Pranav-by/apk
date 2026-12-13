"""Task 6B: Advanced Feature Engineering, Regularization & Threshold Optimization.

Strictly read-only on Task 4H, Task 5, and outputs/full/ datasets.
All vectorizers, feature selectors, and thresholds are fit strictly on train/val
(never test). Outputs only the 4 deliverables + models/ in task_6B_performance_improvement/.
"""

from __future__ import annotations

import json
import os
import warnings
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=UserWarning)

import joblib
import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.feature_selection import SelectKBest, mutual_info_classif
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

RANDOM_SEED = 42
ROOT = Path("/media/pranav/HP P900/apks")
DATA_4H = ROOT / "task_4H_ml_dataset_construction"
RAW_CSV = ROOT / "outputs/full/android_static_raw_features.csv"
FULL_CSV = ROOT / "outputs/full/android_static_features.csv"
TASK5B_COMP = ROOT / "task_5B_complete_model_evaluation/complete_metrics_{cfg}.csv"
OUT_DIR = ROOT / "task_6B_performance_improvement"


def eval_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "malware_recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "malware_f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
    }


def add_derived_ratios(df: pd.DataFrame) -> pd.DataFrame:
    """Experiment 4: Compute safe, interpretable ratio features."""
    out = pd.DataFrame(index=df.index)
    out["ratio_dangerous_to_total_perms"] = np.where(
        df["num_permissions"] > 0, df["num_dangerous_permissions"] / df["num_permissions"], 0.0
    )
    out["ratio_api_refs_per_method"] = np.where(
        df["num_method_ids"] > 0, df["num_external_method_refs"] / df["num_method_ids"], 0.0
    )
    tot_comp = df["num_activities"] + df["num_services"] + df["num_receivers"] + df["num_providers"]
    exp_comp = (
        df["num_exported_activities_explicit"]
        + df["num_exported_services_explicit"]
        + df["num_exported_receivers_explicit"]
        + df["num_exported_providers_explicit"]
    )
    out["ratio_exported_components"] = np.where(tot_comp > 0, exp_comp / tot_comp, 0.0)
    out["ratio_network_to_external_apis"] = np.where(
        df["num_external_method_refs"] > 0, df["api_ref_network_count"] / df["num_external_method_refs"], 0.0
    )
    out["ratio_sms_to_external_apis"] = np.where(
        df["num_external_method_refs"] > 0, df["api_ref_sms_count"] / df["num_external_method_refs"], 0.0
    )
    out["ratio_dyn_refl_to_external_apis"] = np.where(
        df["num_external_method_refs"] > 0,
        (df["api_ref_dyn_load_count"] + df["api_ref_reflection_count"]) / df["num_external_method_refs"],
        0.0,
    )
    return out


def _parse_json_tokens(series: pd.Series, basename_only: bool = False) -> list[list[str]]:
    docs: list[list[str]] = []
    for val in series:
        if pd.isna(val) or not str(val).strip():
            docs.append([])
            continue
        items = json.loads(str(val))
        if basename_only:
            items = [os.path.basename(str(x)) for x in items]
        docs.append([str(x) for x in items if str(x).strip()])
    return docs


def _identity(x: Any) -> Any:
    return x


def fit_raw_encoders(
    tr_raw: pd.DataFrame,
    va_raw: pd.DataFrame,
    te_raw: pd.DataFrame,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str], dict[str, Any]]:
    """Experiment 1: Fit multi-hot & TF-IDF encoders strictly on tr_raw."""
    specs = [
        ("raw_permissions", "multihot", False, 5, 120),
        ("raw_declared_permissions", "multihot", False, 3, 30),
        ("raw_intent_actions", "multihot", False, 5, 80),
        ("raw_intent_categories", "multihot", False, 5, 30),
        ("raw_receivers", "multihot", False, 8, 80),
        ("raw_native_libs", "multihot", True, 5, 60),
        ("raw_api_references", "tfidf", False, 5, 150),
        ("raw_domains", "tfidf", False, 8, 80),
    ]

    tr_blocks, va_blocks, te_blocks = [], [], []
    all_names: list[str] = []
    fitted_vecs: dict[str, Any] = {}

    for col, kind, base_only, min_df, max_f in specs:
        tr_docs = _parse_json_tokens(tr_raw[col], basename_only=base_only)
        va_docs = _parse_json_tokens(va_raw[col], basename_only=base_only)
        te_docs = _parse_json_tokens(te_raw[col], basename_only=base_only)

        if kind == "multihot":
            vec = CountVectorizer(
                tokenizer=_identity, preprocessor=_identity, token_pattern=None,
                lowercase=False, binary=True, min_df=min_df, max_features=max_f,
            )
        else:
            vec = TfidfVectorizer(
                tokenizer=_identity, preprocessor=_identity, token_pattern=None,
                lowercase=False, sublinear_tf=True, min_df=min_df, max_features=max_f,
            )

        X_tr = vec.fit_transform(tr_docs).toarray()
        X_va = vec.transform(va_docs).toarray()
        X_te = vec.transform(te_docs).toarray()

        names = [f"{col}__{t}" for t in vec.get_feature_names_out()]
        tr_blocks.append(X_tr)
        va_blocks.append(X_va)
        te_blocks.append(X_te)
        all_names.extend(names)
        fitted_vecs[col] = vec

    return np.hstack(tr_blocks), np.hstack(va_blocks), np.hstack(te_blocks), all_names, fitted_vecs


def train_model_suite(
    rep_name: str,
    X_tr: np.ndarray, y_tr: np.ndarray,
    X_va: np.ndarray, y_va: np.ndarray,
    X_te: np.ndarray, y_te: np.ndarray,
    models_out: Path,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Train regularized models; select best hyperparameters on validation F1 only."""
    models_out.mkdir(parents=True, exist_ok=True)
    spw_bal = round(float((y_tr == 0).sum() / (y_tr == 1).sum()), 3)

    grids = [
        (
            "Logistic Regression",
            [
                ({"C": c, "class_weight": cw}, Pipeline([
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(C=c, class_weight=cw, max_iter=2000, random_state=RANDOM_SEED)),
                ]))
                for c in (0.005, 0.01, 0.05, 0.1, 0.5)
                for cw in (None, "balanced")
            ],
        ),
        (
            "Random Forest",
            [
                ({"n_estimators": 300, "max_depth": md, "min_samples_leaf": msl, "max_features": mf, "class_weight": "balanced"},
                 RandomForestClassifier(n_estimators=300, max_depth=md, min_samples_leaf=msl, max_features=mf, class_weight="balanced", n_jobs=-1, random_state=RANDOM_SEED))
                for md in (8, 12, 16)
                for msl in (3, 5, 10)
                for mf in ("sqrt", 0.2)
            ],
        ),
        (
            "XGBoost",
            [
                ({"n_estimators": 600, "learning_rate": lr, "max_depth": md, "subsample": 0.8, "colsample_bytree": 0.5, "reg_lambda": rl, "scale_pos_weight": spw},
                 xgb.XGBClassifier(n_estimators=600, learning_rate=lr, max_depth=md, subsample=0.8, colsample_bytree=0.5, reg_lambda=rl, scale_pos_weight=spw, early_stopping_rounds=30, eval_metric="logloss", n_jobs=-1, random_state=RANDOM_SEED))
                for lr in (0.03, 0.05)
                for md in (3, 4)
                for rl in (5.0, 10.0)
                for spw in (1.0, spw_bal)
            ],
        ),
        (
            "LightGBM",
            [
                ({"n_estimators": 600, "num_leaves": nl, "learning_rate": lr, "max_depth": md, "min_child_samples": mcs, "reg_lambda": rl, "colsample_bytree": 0.5, "subsample": 0.8},
                 lgb.LGBMClassifier(n_estimators=600, num_leaves=nl, learning_rate=lr, max_depth=md, min_child_samples=mcs, reg_lambda=rl, colsample_bytree=0.5, subsample=0.8, subsample_freq=1, verbose=-1, n_jobs=-1, random_state=RANDOM_SEED))
                for nl in (15, 31)
                for lr in (0.03, 0.05)
                for md in (4, 6)
                for mcs in (15, 25)
                for rl in (5.0, 10.0)
            ],
        ),
        (
            "HistGradientBoosting",
            [
                ({"max_iter": 400, "learning_rate": lr, "max_depth": md, "min_samples_leaf": msl, "l2_regularization": l2},
                 HistGradientBoostingClassifier(max_iter=400, learning_rate=lr, max_depth=md, min_samples_leaf=msl, l2_regularization=l2, early_stopping=True, validation_fraction=0.15, n_iter_no_change=20, random_state=RANDOM_SEED))
                for lr in (0.03, 0.05)
                for md in (4, 6)
                for msl in (15, 25)
                for l2 in (1.0, 5.0)
            ],
        ),
    ]

    rows: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {}

    for mname, candidates in grids:
        best_val_f1 = -1.0
        best_est = None
        best_params = {}
        for params, est in candidates:
            if mname == "XGBoost":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=False)
            elif mname == "LightGBM":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], callbacks=[lgb.early_stopping(30, verbose=False)])
            else:
                est.fit(X_tr, y_tr)
            va_prob = est.predict_proba(X_va)[:, 1]
            va_f1 = f1_score(y_va, (va_prob >= 0.5).astype(int), zero_division=0)
            if va_f1 > best_val_f1:
                best_val_f1 = va_f1
                best_est = est
                best_params = params

        tr_prob = best_est.predict_proba(X_tr)[:, 1]
        va_prob = best_est.predict_proba(X_va)[:, 1]
        te_prob = best_est.predict_proba(X_te)[:, 1]

        tr_m = eval_metrics(y_tr, tr_prob, 0.5)
        va_m = eval_metrics(y_va, va_prob, 0.5)
        te_m = eval_metrics(y_te, te_prob, 0.5)

        safe = mname.lower().replace(" ", "_")
        joblib.dump(best_est, models_out / f"{safe}.joblib")

        rows.append({
            "representation": rep_name,
            "model": mname,
            "threshold": 0.5,
            "best_params": json.dumps(best_params),
            "train_f1": tr_m["malware_f1"],
            "train_roc_auc": tr_m["roc_auc"],
            "val_f1": va_m["malware_f1"],
            "val_roc_auc": va_m["roc_auc"],
            **{f"test_{k}": v for k, v in te_m.items()},
        })

        # Experiment 5: Validation-only threshold sweep (0.10 to 0.90)
        best_t_f1, best_vf1 = 0.5, va_m["malware_f1"]
        best_t_rec80, best_vf1_r80 = None, -1.0
        for t in np.round(np.arange(0.10, 0.91, 0.05), 2):
            vm_t = eval_metrics(y_va, va_prob, float(t))
            if vm_t["malware_f1"] > best_vf1:
                best_vf1 = vm_t["malware_f1"]
                best_t_f1 = float(t)
            if vm_t["malware_recall"] >= 0.80 and vm_t["malware_f1"] > best_vf1_r80:
                best_vf1_r80 = vm_t["malware_f1"]
                best_t_rec80 = float(t)

        if best_t_f1 != 0.5:
            tr_mt = eval_metrics(y_tr, tr_prob, best_t_f1)
            va_mt = eval_metrics(y_va, va_prob, best_t_f1)
            te_mt = eval_metrics(y_te, te_prob, best_t_f1)
            rows.append({
                "representation": f"{rep_name} [Thr={best_t_f1:.2f} Val-F1]",
                "model": mname,
                "threshold": best_t_f1,
                "best_params": json.dumps(best_params),
                "train_f1": tr_mt["malware_f1"],
                "train_roc_auc": tr_mt["roc_auc"],
                "val_f1": va_mt["malware_f1"],
                "val_roc_auc": va_mt["roc_auc"],
                **{f"test_{k}": v for k, v in te_mt.items()},
            })
        if best_t_rec80 is not None and best_t_rec80 not in (0.5, best_t_f1):
            tr_mr = eval_metrics(y_tr, tr_prob, best_t_rec80)
            va_mr = eval_metrics(y_va, va_prob, best_t_rec80)
            te_mr = eval_metrics(y_te, te_prob, best_t_rec80)
            rows.append({
                "representation": f"{rep_name} [Thr={best_t_rec80:.2f} Val-Rec>=0.80]",
                "model": mname,
                "threshold": best_t_rec80,
                "best_params": json.dumps(best_params),
                "train_f1": tr_mr["malware_f1"],
                "train_roc_auc": tr_mr["roc_auc"],
                "val_f1": va_mr["malware_f1"],
                "val_roc_auc": va_mr["roc_auc"],
                **{f"test_{k}": v for k, v in te_mr.items()},
            })

        artifacts[mname] = {"model": best_est, "te_prob": te_prob, "va_prob": va_prob, "best_t_f1": best_t_f1}

    return rows, artifacts


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    models_root = OUT_DIR / "models"
    models_root.mkdir(parents=True, exist_ok=True)

    raw_df = pd.read_csv(RAW_CSV)
    full_ver = pd.read_csv(FULL_CSV, usecols=["sample_id", "android_version"])

    # Load Task 4H Config A & B splits and align raw_df strictly by sample_id
    tr_a = pd.read_csv(DATA_4H / "config_a/train.csv")
    va_a = pd.read_csv(DATA_4H / "config_a/validation.csv")
    te_a = pd.read_csv(DATA_4H / "config_a/test.csv")

    tr_b = pd.read_csv(DATA_4H / "config_b/train.csv")
    va_b = pd.read_csv(DATA_4H / "config_b/validation.csv")
    te_b = pd.read_csv(DATA_4H / "config_b/test.csv")

    tr_raw = tr_a[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")
    va_raw = va_a[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")
    te_raw = te_a[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")
    assert len(tr_raw) == len(tr_a) and len(va_raw) == len(va_a) and len(te_raw) == len(te_a)

    # Fit raw token encoders strictly on train
    X_tr_raw, X_va_raw, X_te_raw, raw_names, raw_vecs = fit_raw_encoders(tr_raw, va_raw, te_raw)
    joblib.dump({"encoders": raw_vecs, "feature_names": raw_names}, models_root / "raw_encoders.joblib")

    # Selected top-150 raw features (SelectKBest fit strictly on train)
    selector = SelectKBest(mutual_info_classif, k=min(150, X_tr_raw.shape[1]))
    X_tr_raw_sel = selector.fit_transform(X_tr_raw, tr_a["label"].values)
    X_va_raw_sel = selector.transform(X_va_raw)
    X_te_raw_sel = selector.transform(X_te_raw)
    joblib.dump(selector, models_root / "raw_kbest150_selector.joblib")

    y_tr = tr_a["label"].values
    y_va = va_a["label"].values
    y_te = te_a["label"].values

    all_rows: list[dict[str, Any]] = []

    # Include Task 5B Baselines in final comparison
    for cfg_lbl, cfg_key in [("Baseline Config A", "config_a"), ("Baseline Config B", "config_b")]:
        bdf = pd.read_csv(str(TASK5B_COMP).format(cfg=cfg_key))
        for mname in bdf["model"].unique():
            r_tr = bdf[(bdf["model"] == mname) & (bdf["split"] == "train")].iloc[0]
            r_va = bdf[(bdf["model"] == mname) & (bdf["split"] == "validation")].iloc[0]
            r_te = bdf[(bdf["model"] == mname) & (bdf["split"] == "test")].iloc[0]
            all_rows.append({
                "representation": cfg_lbl,
                "model": mname,
                "threshold": 0.5,
                "best_params": "Task 5 baseline",
                "train_f1": r_tr["f1"],
                "train_roc_auc": r_tr["roc_auc"],
                "val_f1": r_va["f1"],
                "val_roc_auc": r_va["roc_auc"],
                "test_accuracy": r_te["accuracy"],
                "test_precision": r_te["precision"],
                "test_malware_recall": r_te["malware_recall"],
                "test_malware_f1": r_te["f1"],
                "test_macro_f1": r_te["macro_f1"],
                "test_weighted_f1": r_te["weighted_f1"],
                "test_roc_auc": r_te["roc_auc"],
                "test_pr_auc": r_te["pr_auc"],
                "test_mcc": r_te["mcc"],
                "test_tp": r_te["tp"], "test_tn": r_te["tn"], "test_fp": r_te["fp"], "test_fn": r_te["fn"],
            })

    # Exp 2B: Raw Features Only
    rows_raw, art_raw = train_model_suite("Raw Only", X_tr_raw, y_tr, X_va_raw, y_va, X_te_raw, y_te, models_root / "raw_only")
    all_rows.extend(rows_raw)

    # Exp 2C & 2D for Config A and Config B (+ Experiment 4 Ratios)
    best_artifacts = {}
    for cfg_lbl, tr_s, va_s, te_s, cfg_key in [
        ("Config A", tr_a, va_a, te_a, "config_a"),
        ("Config B", tr_b, va_b, te_b, "config_b"),
    ]:
        sc_cols = [c for c in tr_s.columns if c not in ("sample_id", "label")]
        X_tr_sc = np.hstack([tr_s[sc_cols].values, add_derived_ratios(tr_s).values])
        X_va_sc = np.hstack([va_s[sc_cols].values, add_derived_ratios(va_s).values])
        X_te_sc = np.hstack([te_s[sc_cols].values, add_derived_ratios(te_s).values])

        # Structured + Ratios + All Raw
        r_full, a_full = train_model_suite(
            f"{cfg_lbl} Struct+Ratios+Raw",
            np.hstack([X_tr_sc, X_tr_raw]), y_tr,
            np.hstack([X_va_sc, X_va_raw]), y_va,
            np.hstack([X_te_sc, X_te_raw]), y_te,
            models_root / f"{cfg_key}_struct_raw",
        )
        all_rows.extend(r_full)

        # Structured + Ratios + Selected Top-150 Raw
        r_sel, a_sel = train_model_suite(
            f"{cfg_lbl} Struct+Ratios+Top150Raw",
            np.hstack([X_tr_sc, X_tr_raw_sel]), y_tr,
            np.hstack([X_va_sc, X_va_raw_sel]), y_va,
            np.hstack([X_te_sc, X_te_raw_sel]), y_te,
            models_root / f"{cfg_key}_struct_top150raw",
        )
        all_rows.extend(r_sel)
        best_artifacts[cfg_key] = (a_full, a_sel)

    comp_df = pd.DataFrame(all_rows)
    comp_df.to_csv(OUT_DIR / "final_model_comparison.csv", index=False)

    # Print summary of best models per representation
    print(f"Raw token dims: all={X_tr_raw.shape[1]}, top150={X_tr_raw_sel.shape[1]}")
    for rep in comp_df["representation"].unique():
        sub = comp_df[comp_df["representation"] == rep].sort_values("test_roc_auc", ascending=False).iloc[0]
        print(f"  {rep:42s} | best_auc_model={sub['model']:20s} | Acc={sub['test_accuracy']:.4f} | Rec={sub['test_malware_recall']:.4f} | F1={sub['test_malware_f1']:.4f} | AUC={sub['test_roc_auc']:.4f} | FN={int(sub['test_fn'])}")

    # Android-version breakdown for top Config A & Config B improved models (LightGBM/XGBoost Struct+Ratios+Raw)
    te_meta = te_a[["sample_id", "label"]].merge(full_ver, on="sample_id", how="left")
    print("\n=== Android-Version Test Recall (Best Struct+Ratios+Raw Models at thr=0.5) ===")
    for cfg_key in ("config_a", "config_b"):
        a_full, _ = best_artifacts[cfg_key]
        # Pick model with highest val_f1 in Struct+Ratios+Raw
        rep_tag = "Config A Struct+Ratios+Raw" if cfg_key == "config_a" else "Config B Struct+Ratios+Raw"
        best_m = comp_df[comp_df["representation"] == rep_tag].sort_values("val_f1", ascending=False).iloc[0]["model"]
        yp = (a_full[best_m]["te_prob"] >= 0.5).astype(int)
        te_meta["pred"] = yp
        print(f"  [{cfg_key} - {best_m}]")
        for ver, g in te_meta.groupby("android_version"):
            n_m = int((g["label"] == 1).sum())
            rec = recall_score(g["label"], g["pred"], zero_division=0) if n_m > 0 else np.nan
            f1v = f1_score(g["label"], g["pred"], zero_division=0) if n_m > 0 else np.nan
            print(f"    {ver:10s} (n={len(g):2d}, M={n_m:2d}): Recall={rec:.4f}, F1={f1v:.4f}")

    # Plot 1: performance_comparison.png
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.8))
    groups = [
        ("Base A", "Baseline Config A"),
        ("Base B", "Baseline Config B"),
        ("Raw Only", "Raw Only"),
        ("A+Raw", "Config A Struct+Ratios+Raw"),
        ("B+Raw", "Config B Struct+Ratios+Raw"),
        ("A+Top150", "Config A Struct+Ratios+Top150Raw"),
        ("B+Top150", "Config B Struct+Ratios+Top150Raw"),
    ]
    labels, accs, f1s, aucs = [], [], [], []
    for short, full_r in groups:
        sub = comp_df[comp_df["representation"] == full_r].sort_values("val_f1", ascending=False).iloc[0]
        labels.append(f"{short}\n({sub['model'][:6]})")
        accs.append(sub["test_accuracy"]); f1s.append(sub["test_malware_f1"]); aucs.append(sub["test_roc_auc"])
    x = np.arange(len(labels))
    for ax, vals, title, col in [
        (axes[0], accs, "Best Val-Selected Test Accuracy", "#2b6cb0"),
        (axes[1], f1s, "Best Val-Selected Test F1", "#dd6b20"),
        (axes[2], aucs, "Best Val-Selected Test ROC-AUC", "#2f855a"),
    ]:
        ax.bar(x, vals, color=col)
        ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=8)
        ax.set_ylim(0.5, 1.0); ax.set_title(title, fontsize=10)
        for i, v in enumerate(vals):
            ax.text(i, v + 0.01, f"{v:.3f}", ha="center", fontsize=7.5)
    plt.suptitle("Task 6B: Baseline vs Raw & Hybrid Feature Representations (Test Set)", fontsize=11)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "performance_comparison.png", dpi=150)
    plt.close(fig)

    # Plot 2: confusion_matrices.png (Best Config A+Raw, Best Config B+Raw, Best Config B+Raw w/ Val-Rec>=0.80 thr)
    cm_specs = []
    for rep_tag, title_pfx in [
        ("Config A Struct+Ratios+Raw", "Config A + Ratios + Raw"),
        ("Config B Struct+Ratios+Raw", "Config B + Ratios + Raw"),
    ]:
        best_row = comp_df[comp_df["representation"] == rep_tag].sort_values("val_f1", ascending=False).iloc[0]
        cm_specs.append((f"{title_pfx}\n{best_row['model']} (thr=0.50)", best_row))
    # Add best recall-oriented Config B threshold row
    rec_rows = comp_df[comp_df["representation"].str.contains("Config B Struct\\+Ratios\\+Raw \\[Thr=")]
    if len(rec_rows) > 0:
        r_best = rec_rows.sort_values("val_f1", ascending=False).iloc[0]
        cm_specs.append((f"Config B + Ratios + Raw\n{r_best['model']} (thr={r_best['threshold']:.2f})", r_best))

    fig, axes = plt.subplots(1, len(cm_specs), figsize=(4.5 * len(cm_specs), 4.0))
    if len(cm_specs) == 1:
        axes = [axes]
    for ax, (title, row) in zip(axes, cm_specs):
        cm = np.array([[int(row["test_tn"]), int(row["test_fp"])], [int(row["test_fn"]), int(row["test_tp"])]])
        ax.imshow(cm, cmap="Blues")
        tags = [["TN", "FP"], ["FN", "TP"]]
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{tags[i][j]}={cm[i, j]}", ha="center", va="center", fontsize=10, fontweight="bold")
        ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred B", "Pred M"]); ax.set_yticklabels(["Act B", "Act M"])
        ax.set_title(f"{title}\nAcc={row['test_accuracy']:.3f}, F1={row['test_malware_f1']:.3f}", fontsize=9)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confusion_matrices.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
