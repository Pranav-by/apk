"""Task 6C: Final ML Model Selection, Feature Ablation & 1,863-APK Predictions.

Strictly preserves Task 4H splits and Task 6B outputs.
Model, representation, and threshold selection are locked strictly on validation.csv
before evaluating test.csv. Train predictions are genuine 5-fold StratifiedGroupKFold OOF.
"""

from __future__ import annotations

import json
import os
import platform
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=UserWarning)

import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb
from sklearn.base import clone
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

RANDOM_SEED = 42
ROOT = Path("/media/pranav/HP P900/apks")
DATA_4H = ROOT / "task_4H_ml_dataset_construction"
FULL_CSV = ROOT / "outputs/full/android_static_features.csv"
RAW_CSV = ROOT / "outputs/full/android_static_raw_features.csv"
OUT_DIR = ROOT / "final_ml_predictions"


def _identity(x: Any) -> Any:
    return x


def eval_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "tp": int(tp), "tn": int(tn), "fp": int(fp), "fn": int(fn),
    }


def add_derived_ratios(df: pd.DataFrame) -> pd.DataFrame:
    out = pd.DataFrame(index=df.index)
    out["ratio_dangerous_to_total_perms"] = np.where(df["num_permissions"] > 0, df["num_dangerous_permissions"] / df["num_permissions"], 0.0)
    out["ratio_api_refs_per_method"] = np.where(df["num_method_ids"] > 0, df["num_external_method_refs"] / df["num_method_ids"], 0.0)
    tot_comp = df["num_activities"] + df["num_services"] + df["num_receivers"] + df["num_providers"]
    exp_comp = df["num_exported_activities_explicit"] + df["num_exported_services_explicit"] + df["num_exported_receivers_explicit"] + df["num_exported_providers_explicit"]
    out["ratio_exported_components"] = np.where(tot_comp > 0, exp_comp / tot_comp, 0.0)
    out["ratio_network_to_external_apis"] = np.where(df["num_external_method_refs"] > 0, df["api_ref_network_count"] / df["num_external_method_refs"], 0.0)
    out["ratio_sms_to_external_apis"] = np.where(df["num_external_method_refs"] > 0, df["api_ref_sms_count"] / df["num_external_method_refs"], 0.0)
    out["ratio_dyn_refl_to_external_apis"] = np.where(df["num_external_method_refs"] > 0, (df["api_ref_dyn_load_count"] + df["api_ref_reflection_count"]) / df["num_external_method_refs"], 0.0)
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


def fit_transform_raw(
    tr_raw: pd.DataFrame,
    other_raws: list[pd.DataFrame],
) -> tuple[np.ndarray, list[np.ndarray], list[str]]:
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
    tr_blocks = []
    other_blocks = [[] for _ in other_raws]
    names: list[str] = []

    for col, kind, base_only, min_df, max_f in specs:
        tr_docs = _parse_json_tokens(tr_raw[col], basename_only=base_only)
        if kind == "multihot":
            vec = CountVectorizer(tokenizer=_identity, preprocessor=_identity, token_pattern=None, lowercase=False, binary=True, min_df=min_df, max_features=max_f)
        else:
            vec = TfidfVectorizer(tokenizer=_identity, preprocessor=_identity, token_pattern=None, lowercase=False, sublinear_tf=True, min_df=min_df, max_features=max_f)
        tr_blocks.append(vec.fit_transform(tr_docs).toarray())
        for idx, odf in enumerate(other_raws):
            odocs = _parse_json_tokens(odf[col], basename_only=base_only)
            other_blocks[idx].append(vec.transform(odocs).toarray())
        names.extend([f"{col}__{t}" for t in vec.get_feature_names_out()])

    return np.hstack(tr_blocks), [np.hstack(ob) for ob in other_blocks], names


def select_balanced_threshold(y_val: np.ndarray, val_prob: np.ndarray) -> tuple[float, dict[str, Any]]:
    """Select threshold on validation balancing F1, recall, and precision (never test)."""
    best_t = 0.5
    best_score = -1.0
    best_m = eval_metrics(y_val, val_prob, 0.5)
    # Prefer balanced operating point: precision >= 0.60 and recall >= 0.65, maximizing F1
    for t in np.round(np.arange(0.15, 0.86, 0.025), 4):
        m = eval_metrics(y_val, val_prob, float(t))
        if m["precision"] >= 0.60 and m["recall"] >= 0.65:
            if m["f1"] > best_score:
                best_score = m["f1"]
                best_t = float(t)
                best_m = m
    if best_score < 0:
        for t in np.round(np.arange(0.15, 0.86, 0.025), 4):
            m = eval_metrics(y_val, val_prob, float(t))
            if m["f1"] > best_score:
                best_score = m["f1"]
                best_t = float(t)
                best_m = m
    return best_t, best_m


def build_connected_groups(df: pd.DataFrame) -> np.ndarray:
    n = len(df)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for col in ("sha256", "duplicate_group", "package_name", "raw_cert_sha256"):
        buckets: dict[str, list[int]] = defaultdict(list)
        for idx, val in enumerate(df[col]):
            if pd.notna(val) and str(val).strip():
                buckets[str(val).strip()].append(idx)
        for idxs in buckets.values():
            if len(idxs) > 1:
                for o in idxs[1:]:
                    union(idxs[0], o)
    return np.array([find(i) for i in range(n)])


def run_ablation_suite(
    exp_name: str,
    X_tr: np.ndarray, y_tr: np.ndarray,
    X_va: np.ndarray, y_va: np.ndarray,
    X_te: np.ndarray, y_te: np.ndarray,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    spw_bal = round(float((y_tr == 0).sum() / (y_tr == 1).sum()), 3)
    grids = [
        (
            "Logistic Regression",
            [
                ({"C": c, "class_weight": cw}, Pipeline([
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(C=c, class_weight=cw, max_iter=2000, random_state=RANDOM_SEED)),
                ]))
                for c in (0.005, 0.01, 0.05, 0.1)
                for cw in (None, "balanced")
            ],
        ),
        (
            "Random Forest",
            [
                ({"n_estimators": 300, "max_depth": md, "min_samples_leaf": msl, "max_features": mf, "class_weight": "balanced"},
                 RandomForestClassifier(n_estimators=300, max_depth=md, min_samples_leaf=msl, max_features=mf, class_weight="balanced", n_jobs=-1, random_state=RANDOM_SEED))
                for md in (8, 12, 16)
                for msl in (3, 5)
                for mf in ("sqrt", 0.2)
            ],
        ),
        (
            "HistGradientBoosting",
            [
                ({"max_iter": 300, "learning_rate": lr, "max_depth": md, "min_samples_leaf": msl, "l2_regularization": l2},
                 HistGradientBoostingClassifier(max_iter=300, learning_rate=lr, max_depth=md, min_samples_leaf=msl, l2_regularization=l2, early_stopping=True, validation_fraction=0.15, n_iter_no_change=20, random_state=RANDOM_SEED))
                for lr in (0.03, 0.05)
                for md in (4, 6)
                for msl in (15, 25)
                for l2 in (1.0, 5.0)
            ],
        ),
        (
            "XGBoost",
            [
                ({"n_estimators": 500, "learning_rate": lr, "max_depth": md, "subsample": 0.8, "colsample_bytree": 0.5, "reg_lambda": rl, "scale_pos_weight": spw},
                 xgb.XGBClassifier(n_estimators=500, learning_rate=lr, max_depth=md, subsample=0.8, colsample_bytree=0.5, reg_lambda=rl, scale_pos_weight=spw, early_stopping_rounds=25, eval_metric="logloss", n_jobs=-1, random_state=RANDOM_SEED))
                for lr in (0.03, 0.05)
                for md in (3, 4)
                for rl in (5.0, 10.0)
                for spw in (1.0, spw_bal)
            ],
        ),
        (
            "LightGBM",
            [
                ({"n_estimators": 500, "num_leaves": nl, "learning_rate": lr, "max_depth": md, "min_child_samples": mcs, "reg_lambda": rl, "colsample_bytree": 0.5, "subsample": 0.8},
                 lgb.LGBMClassifier(n_estimators=500, num_leaves=nl, learning_rate=lr, max_depth=md, min_child_samples=mcs, reg_lambda=rl, colsample_bytree=0.5, subsample=0.8, subsample_freq=1, verbose=-1, n_jobs=-1, random_state=RANDOM_SEED))
                for nl in (15, 31)
                for lr in (0.03, 0.05)
                for md in (4, 6)
                for mcs in (15, 25)
                for rl in (5.0, 10.0)
            ],
        ),
    ]

    rows = []
    arts = {}
    for mname, cands in grids:
        best_vf1, best_est, best_params = -1.0, None, {}
        for params, est in cands:
            if mname == "XGBoost":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=False)
            elif mname == "LightGBM":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], callbacks=[lgb.early_stopping(25, verbose=False)])
            else:
                est.fit(X_tr, y_tr)
            vp = est.predict_proba(X_va)[:, 1]
            vf1 = f1_score(y_va, (vp >= 0.5).astype(int), zero_division=0)
            if vf1 > best_vf1:
                best_vf1, best_est, best_params = vf1, est, params

        va_prob = best_est.predict_proba(X_va)[:, 1]
        sel_thr, va_m = select_balanced_threshold(y_va, va_prob)
        te_prob = best_est.predict_proba(X_te)[:, 1]
        te_m = eval_metrics(y_te, te_prob, sel_thr)

        rows.append({
            "experiment": exp_name,
            "model": mname,
            "selected_threshold": sel_thr,
            "best_params": json.dumps(best_params),
            **{f"val_{k}": v for k, v in va_m.items()},
            **{f"test_{k}": v for k, v in te_m.items()},
        })
        arts[mname] = {"model": best_est, "params": best_params, "thr": sel_thr, "val_m": va_m, "test_m": te_m, "va_prob": va_prob, "te_prob": te_prob}
    return rows, arts


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    full_meta = pd.read_csv(FULL_CSV, usecols=["sample_id", "apk_filename", "sha256", "duplicate_group", "package_name", "android_version"])
    raw_df = pd.read_csv(RAW_CSV)

    tr_a = pd.read_csv(DATA_4H / "config_a/train.csv")
    va_a = pd.read_csv(DATA_4H / "config_a/validation.csv")
    te_a = pd.read_csv(DATA_4H / "config_a/test.csv")

    tr_b = pd.read_csv(DATA_4H / "config_b/train.csv")
    va_b = pd.read_csv(DATA_4H / "config_b/validation.csv")
    te_b = pd.read_csv(DATA_4H / "config_b/test.csv")

    # Verify zero SDK leakage in Config B
    cols_b = [c for c in tr_b.columns if c not in ("sample_id", "label")]
    assert not any("sdk" in c.lower() for c in cols_b), "SDK column found in Config B!"
    cols_a = [c for c in tr_a.columns if c not in ("sample_id", "label")]

    tr_raw = tr_b[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")
    va_raw = va_b[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")
    te_raw = te_b[["sample_id", "label"]].merge(raw_df, on=["sample_id", "label"], how="left")

    X_tr_raw, (X_va_raw, X_te_raw), raw_names = fit_transform_raw(tr_raw, [va_raw, te_raw])

    X_tr_b_sc = tr_b[cols_b].values
    X_va_b_sc = va_b[cols_b].values
    X_te_b_sc = te_b[cols_b].values

    X_tr_b_rat = np.hstack([X_tr_b_sc, add_derived_ratios(tr_b).values])
    X_va_b_rat = np.hstack([X_va_b_sc, add_derived_ratios(va_b).values])
    X_te_b_rat = np.hstack([X_te_b_sc, add_derived_ratios(te_b).values])
    ratio_names = list(add_derived_ratios(tr_b).columns)

    X_tr_a_rat = np.hstack([tr_a[cols_a].values, add_derived_ratios(tr_a).values])
    X_va_a_rat = np.hstack([va_a[cols_a].values, add_derived_ratios(va_a).values])
    X_te_a_rat = np.hstack([te_a[cols_a].values, add_derived_ratios(te_a).values])

    y_tr, y_va, y_te = tr_b["label"].values, va_b["label"].values, te_b["label"].values

    experiments = [
        ("Exp A: Config B Structured Only", X_tr_b_sc, X_va_b_sc, X_te_b_sc, cols_b),
        ("Exp B: Raw Tokens Only", X_tr_raw, X_va_raw, X_te_raw, raw_names),
        ("Exp C: Config B Struct+Ratios+Raw", np.hstack([X_tr_b_rat, X_tr_raw]), np.hstack([X_va_b_rat, X_va_raw]), np.hstack([X_te_b_rat, X_te_raw]), cols_b + ratio_names + raw_names),
        ("Exp D: Config A Struct+Ratios+Raw", np.hstack([X_tr_a_rat, X_tr_raw]), np.hstack([X_va_a_rat, X_va_raw]), np.hstack([X_te_a_rat, X_te_raw]), cols_a + ratio_names + raw_names),
    ]

    all_model_rows = []
    ablation_rows = []
    exp_arts = {}
    exp_feat_names = {}

    for ename, xtr, xva, xte, fnames in experiments:
        rows, arts = run_ablation_suite(ename, xtr, y_tr, xva, y_va, xte, y_te)
        all_model_rows.extend(rows)
        exp_arts[ename] = arts
        exp_feat_names[ename] = fnames
        best_r = sorted(rows, key=lambda r: (r["val_f1"], r["val_roc_auc"]), reverse=True)[0]
        ablation_rows.append(best_r)

    pd.DataFrame(all_model_rows).to_csv(OUT_DIR / "model_comparison.csv", index=False)
    abl_df = pd.DataFrame(ablation_rows)
    abl_df.to_csv(OUT_DIR / "feature_ablation_comparison.csv", index=False)

    # Lock primary Config B selection strictly on validation (competing Exp B vs Exp C, and Exp A)
    cb_candidates = [r for r in ablation_rows if not r["experiment"].startswith("Exp D")]
    winner_row = sorted(cb_candidates, key=lambda r: (r["val_f1"], r["val_roc_auc"]), reverse=True)[0]
    win_exp = winner_row["experiment"]
    win_model_name = winner_row["model"]
    win_thr = float(winner_row["selected_threshold"])
    win_art = exp_arts[win_exp][win_model_name]
    win_fnames = exp_feat_names[win_exp]

    print(f"LOCKED ON VALIDATION -> {win_exp} | Model={win_model_name} | Thr={win_thr} | Val F1={winner_row['val_f1']} | Val AUC={winner_row['val_roc_auc']}")
    print(f"UNTOUCHED TEST RESULT -> Acc={winner_row['test_accuracy']} | Prec={winner_row['test_precision']} | Rec={winner_row['test_recall']} | F1={winner_row['test_f1']} | AUC={winner_row['test_roc_auc']} | FP={winner_row['test_fp']} | FN={winner_row['test_fn']}")

    # Generate genuine 5-fold StratifiedGroupKFold OOF predictions on train (1,306 APKs)
    tr_full_meta = tr_b[["sample_id", "label"]].merge(full_meta, on="sample_id", how="left").merge(raw_df[["sample_id", "raw_cert_sha256"]], on="sample_id", how="left")
    tr_groups = build_connected_groups(tr_full_meta)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)

    oof_probs = np.zeros(len(tr_b), dtype=float)
    oof_folds = np.full(len(tr_b), -1, dtype=int)

    for fold_idx, (f_tr_idx, f_val_idx) in enumerate(sgkf.split(tr_b, y_tr, tr_groups)):
        oof_folds[f_val_idx] = fold_idx
        # Fit raw encoders strictly on fold train indices
        if win_exp == "Exp A: Config B Structured Only":
            Xf_tr = X_tr_b_sc[f_tr_idx]
            Xf_va = X_tr_b_sc[f_val_idx]
        elif win_exp == "Exp B: Raw Tokens Only":
            Xf_tr, (Xf_va,), _ = fit_transform_raw(tr_raw.iloc[f_tr_idx], [tr_raw.iloc[f_val_idx]])
        else:
            Xf_tr_r, (Xf_va_r,), _ = fit_transform_raw(tr_raw.iloc[f_tr_idx], [tr_raw.iloc[f_val_idx]])
            Xf_tr = np.hstack([X_tr_b_rat[f_tr_idx], Xf_tr_r])
            Xf_va = np.hstack([X_tr_b_rat[f_val_idx], Xf_va_r])

        p = win_art["params"]
        if win_model_name == "Logistic Regression":
            est_f = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(C=p["C"], class_weight=p["class_weight"], max_iter=2000, random_state=RANDOM_SEED))])
            est_f.fit(Xf_tr, y_tr[f_tr_idx])
        elif win_model_name == "Random Forest":
            est_f = RandomForestClassifier(n_estimators=p["n_estimators"], max_depth=p["max_depth"], min_samples_leaf=p["min_samples_leaf"], max_features=p["max_features"], class_weight="balanced", n_jobs=-1, random_state=RANDOM_SEED)
            est_f.fit(Xf_tr, y_tr[f_tr_idx])
        elif win_model_name == "HistGradientBoosting":
            est_f = HistGradientBoostingClassifier(max_iter=300, learning_rate=p["learning_rate"], max_depth=p["max_depth"], min_samples_leaf=p["min_samples_leaf"], l2_regularization=p["l2_regularization"], early_stopping=True, validation_fraction=0.15, n_iter_no_change=20, random_state=RANDOM_SEED)
            est_f.fit(Xf_tr, y_tr[f_tr_idx])
        elif win_model_name == "XGBoost":
            best_nt = getattr(win_art["model"], "best_iteration", 150) or 150
            est_f = xgb.XGBClassifier(n_estimators=int(best_nt) + 1, learning_rate=p["learning_rate"], max_depth=p["max_depth"], subsample=0.8, colsample_bytree=0.5, reg_lambda=p["reg_lambda"], scale_pos_weight=p["scale_pos_weight"], n_jobs=-1, random_state=RANDOM_SEED)
            est_f.fit(Xf_tr, y_tr[f_tr_idx], verbose=False)
        else:  # LightGBM
            best_nt = getattr(win_art["model"], "best_iteration_", 150) or 150
            est_f = lgb.LGBMClassifier(n_estimators=int(best_nt), num_leaves=p["num_leaves"], learning_rate=p["learning_rate"], max_depth=p["max_depth"], min_child_samples=p["min_child_samples"], reg_lambda=p["reg_lambda"], colsample_bytree=0.5, subsample=0.8, subsample_freq=1, verbose=-1, n_jobs=-1, random_state=RANDOM_SEED)
            est_f.fit(Xf_tr, y_tr[f_tr_idx])

        oof_probs[f_val_idx] = est_f.predict_proba(Xf_va)[:, 1]

    def _build_pred_df(sp_df: pd.DataFrame, probs: np.ndarray, sp_name: str, method: str, folds: np.ndarray | None) -> pd.DataFrame:
        m = sp_df[["sample_id", "label"]].merge(full_meta[["sample_id", "apk_filename"]], on="sample_id", how="left")
        preds = (probs >= win_thr).astype(int)
        return pd.DataFrame({
            "apk_id": m["sample_id"].values,
            "apk_name": m["apk_filename"].values,
            "actual_label": m["label"].values,
            "predicted_label": preds,
            "malware_probability": np.round(probs, 6),
            "threshold": win_thr,
            "prediction_correct": (preds == m["label"].values),
            "dataset_split": sp_name,
            "prediction_method": method,
            "model_name": win_model_name,
            "feature_configuration": win_exp,
            "fold_number": folds if folds is not None else np.nan,
        })

    df_tr_oof = _build_pred_df(tr_b, oof_probs, "train", "5fold_group_oof", oof_folds)
    df_va_pred = _build_pred_df(va_b, win_art["va_prob"], "validation", "train_fitted_model", None)
    df_te_pred = _build_pred_df(te_b, win_art["te_prob"], "test", "train_fitted_model", None)
    df_all = pd.concat([df_tr_oof, df_va_pred, df_te_pred], ignore_index=True)

    # Data Integrity Assertions
    assert len(df_all) == 1863
    assert df_all["apk_id"].nunique() == 1863
    assert df_all["malware_probability"].between(0.0, 1.0).all()
    assert df_all["predicted_label"].isna().sum() == 0
    assert (df_all["predicted_label"] == (df_all["malware_probability"] >= win_thr).astype(int)).all()
    assert (df_tr_oof["fold_number"] >= 0).all()

    df_tr_oof.to_csv(OUT_DIR / "train_oof_predictions.csv", index=False)
    df_va_pred.to_csv(OUT_DIR / "validation_predictions.csv", index=False)
    df_te_pred.to_csv(OUT_DIR / "test_predictions_278.csv", index=False)
    df_all.to_csv(OUT_DIR / "final_ml_predictions_all_1863.csv", index=False)

    # Classification report & confusion matrix on test
    rep_txt = classification_report(y_te, df_te_pred["predicted_label"].values, target_names=["Benign (0)", "Malware (1)"], digits=4)
    (OUT_DIR / "test_classification_report.txt").write_text(
        f"Selected Configuration: {win_exp}\nModel: {win_model_name}\nThreshold: {win_thr}\n\n{rep_txt}\n",
        encoding="utf-8",
    )

    cm = confusion_matrix(y_te, df_te_pred["predicted_label"].values, labels=[0, 1])
    fig, ax = plt.subplots(figsize=(4.5, 4.0))
    ax.imshow(cm, cmap="Blues")
    tags = [["TN", "FP"], ["FN", "TP"]]
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{tags[i][j]}={cm[i, j]}", ha="center", va="center", fontsize=11, fontweight="bold")
    ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred Benign", "Pred Malware"]); ax.set_yticklabels(["Act Benign", "Act Malware"])
    ax.set_title(f"Test Confusion Matrix ({win_model_name}, thr={win_thr})\nAcc={winner_row['test_accuracy']:.3f}, F1={winner_row['test_f1']:.3f}", fontsize=9.5)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "test_confusion_matrix.png", dpi=150)
    plt.close(fig)

    # Feature importance plot
    est = win_art["model"]
    if hasattr(est, "feature_importances_"):
        imps = est.feature_importances_
    elif hasattr(est, "named_steps"):
        imps = np.abs(est.named_steps["clf"].coef_[0])
    else:
        from sklearn.inspection import permutation_importance
        xva_win = experiments[[e[0] for e in experiments].index(win_exp)][2]
        imps = permutation_importance(est, xva_win, y_va, n_repeats=10, random_state=RANDOM_SEED, scoring="f1", n_jobs=-1).importances_mean

    imp_df = pd.DataFrame({"feature": win_fnames, "importance": imps}).sort_values("importance", ascending=False).head(20).iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.barh(imp_df["feature"], imp_df["importance"], color="#2b6cb0")
    ax.set_title(f"Top 20 Features — {win_model_name} ({win_exp})", fontsize=9.5)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "feature_importance.png", dpi=150)
    plt.close(fig)

    oof_m = eval_metrics(y_tr, oof_probs, win_thr)
    (OUT_DIR / "reproducibility_config.json").write_text(json.dumps({
        "random_seed": RANDOM_SEED,
        "python": platform.python_version(),
        "sklearn": sklearn.__version__,
        "xgboost": xgb.__version__,
        "lightgbm": lgb.__version__,
        "selected_experiment": win_exp,
        "selected_model": win_model_name,
        "selected_threshold": win_thr,
        "best_params": win_art["params"],
        "oof_train_metrics": oof_m,
        "validation_metrics": winner_row,
        "total_predictions": len(df_all),
    }, indent=2), encoding="utf-8")

    print("OOF Train metrics:", oof_m)
    print("Ablation comparison:\n", abl_df[["experiment", "model", "selected_threshold", "val_f1", "val_roc_auc", "test_accuracy", "test_recall", "test_precision", "test_f1", "test_roc_auc"]].to_string(index=False))


if __name__ == "__main__":
    main()

