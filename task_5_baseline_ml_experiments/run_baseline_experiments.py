"""Task 5: Baseline Machine Learning Experiments (Config A vs Config B).

Strictly uses task_4H_ml_dataset_construction/ splits.
Model selection is performed strictly on validation.csv; test.csv is evaluated once
per selected model. Records unavailable packages (xgboost, lightgbm, shap) honestly.
"""

from __future__ import annotations

import json
import platform
import time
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
import shap
import sklearn
import xgboost as xgb
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

RANDOM_SEED = 42
PROJECT_ROOT = Path("/media/pranav/HP P900/apks")
DATA_DIR = PROJECT_ROOT / "task_4H_ml_dataset_construction"
OUT_DIR = PROJECT_ROOT / "task_5_baseline_ml_experiments"


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "specificity": round(float(spec), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
    }


def load_config_splits(cfg_name: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]:
    cfg_dir = DATA_DIR / cfg_name
    tr = pd.read_csv(cfg_dir / "train.csv")
    va = pd.read_csv(cfg_dir / "validation.csv")
    te = pd.read_csv(cfg_dir / "test.csv")
    feat_cols = [c for c in tr.columns if c not in ("sample_id", "label")]
    return tr, va, te, feat_cols


def select_and_evaluate(
    cfg_name: str,
    tr: pd.DataFrame,
    va: pd.DataFrame,
    te: pd.DataFrame,
    feat_cols: list[str],
) -> tuple[pd.DataFrame, dict[str, Any]]:
    X_tr, y_tr = tr[feat_cols].values, tr["label"].values
    X_va, y_va = va[feat_cols].values, va["label"].values
    X_te, y_te = te[feat_cols].values, te["label"].values

    model_grids: list[tuple[str, list[tuple[dict[str, Any], Any]]]] = [
        (
            "Logistic Regression",
            [
                ({"C": c, "class_weight": cw}, Pipeline([
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(C=c, class_weight=cw, max_iter=2000, random_state=RANDOM_SEED)),
                ]))
                for c in (0.01, 0.1, 1.0, 10.0)
                for cw in (None, "balanced")
            ],
        ),
        (
            "Decision Tree",
            [
                ({"max_depth": md, "min_samples_leaf": msl, "class_weight": cw},
                 DecisionTreeClassifier(max_depth=md, min_samples_split=10, min_samples_leaf=msl, class_weight=cw, random_state=RANDOM_SEED))
                for md in (4, 6, 8, 12)
                for msl in (2, 5, 10)
                for cw in (None, "balanced")
            ],
        ),
        (
            "Random Forest",
            [
                ({"n_estimators": ne, "max_depth": md, "min_samples_leaf": msl, "max_features": "sqrt", "class_weight": cw},
                 RandomForestClassifier(n_estimators=ne, max_depth=md, min_samples_leaf=msl, max_features="sqrt", class_weight=cw, n_jobs=-1, random_state=RANDOM_SEED))
                for ne in (200, 400)
                for md in (10, 16, None)
                for msl in (1, 3)
                for cw in (None, "balanced")
            ],
        ),
        (
            "HistGradientBoosting (sklearn)",
            [
                ({"max_iter": mi, "learning_rate": lr, "max_depth": md, "min_samples_leaf": msl},
                 HistGradientBoostingClassifier(max_iter=mi, learning_rate=lr, max_depth=md, min_samples_leaf=msl, early_stopping=True, validation_fraction=0.15, n_iter_no_change=15, random_state=RANDOM_SEED))
                for mi in (200, 400)
                for lr in (0.03, 0.05, 0.1)
                for md in (4, 6, 8)
                for msl in (10, 20)
            ],
        ),
        (
            "XGBoost",
            [
                ({"n_estimators": 500, "learning_rate": lr, "max_depth": md, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": rl, "scale_pos_weight": spw},
                 xgb.XGBClassifier(n_estimators=500, learning_rate=lr, max_depth=md, subsample=0.8, colsample_bytree=0.8, reg_lambda=rl, scale_pos_weight=spw, early_stopping_rounds=25, eval_metric="logloss", n_jobs=-1, random_state=RANDOM_SEED))
                for lr in (0.03, 0.05, 0.1)
                for md in (4, 6)
                for rl in (1.0, 5.0)
                for spw in (1.0, round(float((y_tr == 0).sum() / (y_tr == 1).sum()), 3))
            ],
        ),
        (
            "LightGBM",
            [
                ({"n_estimators": 500, "num_leaves": nl, "learning_rate": lr, "max_depth": md, "min_child_samples": mcs, "subsample": 0.8, "colsample_bytree": 0.8},
                 lgb.LGBMClassifier(n_estimators=500, num_leaves=nl, learning_rate=lr, max_depth=md, min_child_samples=mcs, subsample=0.8, subsample_freq=1, colsample_bytree=0.8, verbose=-1, n_jobs=-1, random_state=RANDOM_SEED))
                for nl in (15, 31)
                for lr in (0.03, 0.05, 0.1)
                for md in (5, 8)
                for mcs in (10, 20)
            ],
        ),
    ]

    model_dir = OUT_DIR / "models" / cfg_name
    model_dir.mkdir(parents=True, exist_ok=True)

    results = []
    fitted_artifacts: dict[str, Any] = {}

    for model_name, candidates in model_grids:
        best_val_f1 = -1.0
        best_params: dict[str, Any] = {}
        best_model = None
        best_val_metrics: dict[str, Any] = {}
        best_train_time = 0.0

        for params, est in candidates:
            t0 = time.perf_counter()
            if model_name == "XGBoost":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=False)
            elif model_name == "LightGBM":
                est.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], callbacks=[lgb.early_stopping(25, verbose=False)])
            else:
                est.fit(X_tr, y_tr)
            dt = time.perf_counter() - t0

            va_prob = est.predict_proba(X_va)[:, 1]
            va_pred = (va_prob >= 0.5).astype(int)
            va_m = compute_metrics(y_va, va_pred, va_prob)
            if va_m["f1"] > best_val_f1:
                best_val_f1 = va_m["f1"]
                best_params = params
                best_model = est
                best_val_metrics = va_m
                best_train_time = round(dt, 4)

        # Evaluate selected model on train (overfit check) and test (once!)
        tr_prob = best_model.predict_proba(X_tr)[:, 1]
        tr_pred = (tr_prob >= 0.5).astype(int)
        tr_m = compute_metrics(y_tr, tr_pred, tr_prob)

        te_prob = best_model.predict_proba(X_te)[:, 1]
        te_pred = (te_prob >= 0.5).astype(int)
        te_m = compute_metrics(y_te, te_pred, te_prob)

        safe_name = model_name.lower().replace(" ", "_").replace("(", "").replace(")", "")
        joblib.dump(best_model, model_dir / f"{safe_name}.joblib")

        results.append({
            "config": cfg_name,
            "model": model_name,
            "status": "COMPLETED",
            "best_params": json.dumps(best_params),
            "train_time_s": best_train_time,
            "train_f1": tr_m["f1"],
            "train_roc_auc": tr_m["roc_auc"],
            "val_f1": best_val_metrics["f1"],
            "val_roc_auc": best_val_metrics["roc_auc"],
            **{f"test_{k}": v for k, v in te_m.items()},
        })
        fitted_artifacts[model_name] = {
            "model": best_model,
            "params": best_params,
            "val_metrics": best_val_metrics,
            "test_metrics": te_m,
            "test_prob": te_prob,
            "test_pred": te_pred,
        }

    return pd.DataFrame(results), fitted_artifacts


def run_all() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "plots").mkdir(parents=True, exist_ok=True)

    tr_a, va_a, te_a, cols_a = load_config_splits("config_a")
    tr_b, va_b, te_b, cols_b = load_config_splits("config_b")

    res_a, art_a = select_and_evaluate("config_a", tr_a, va_a, te_a, cols_a)
    res_b, art_b = select_and_evaluate("config_b", tr_b, va_b, te_b, cols_b)

    res_a.to_csv(OUT_DIR / "baseline_results_config_a.csv", index=False)
    res_b.to_csv(OUT_DIR / "baseline_results_config_b.csv", index=False)

    # Model comparison table (Config A vs Config B)
    comp_rows = []
    for mname in ["Logistic Regression", "Decision Tree", "Random Forest", "HistGradientBoosting (sklearn)", "XGBoost", "LightGBM"]:
        ra = res_a[res_a["model"] == mname].iloc[0]
        rb = res_b[res_b["model"] == mname].iloc[0]
        comp_rows.append({
            "Model": mname,
            "Status": ra["status"],
            "ConfigA_Test_F1": ra.get("test_f1", np.nan),
            "ConfigB_Test_F1": rb.get("test_f1", np.nan),
            "ConfigA_Test_ROC_AUC": ra.get("test_roc_auc", np.nan),
            "ConfigB_Test_ROC_AUC": rb.get("test_roc_auc", np.nan),
            "ConfigA_Test_Recall": ra.get("test_recall", np.nan),
            "ConfigB_Test_Recall": rb.get("test_recall", np.nan),
            "ConfigA_Test_Precision": ra.get("test_precision", np.nan),
            "ConfigB_Test_Precision": rb.get("test_precision", np.nan),
            "ConfigA_Test_FPR": ra.get("test_fpr", np.nan),
            "ConfigB_Test_FPR": rb.get("test_fpr", np.nan),
            "ConfigA_Test_FNR": ra.get("test_fnr", np.nan),
            "ConfigB_Test_FNR": rb.get("test_fnr", np.nan),
        })
    comp_df = pd.DataFrame(comp_rows)
    comp_df.to_csv(OUT_DIR / "model_comparison.csv", index=False)

    # Per-class metrics (benign specificity vs malware recall/precision/F1)
    pc_rows = []
    for df_r in (res_a, res_b):
        for _, r in df_r[df_r["status"] == "COMPLETED"].iterrows():
            pc_rows.append({
                "config": r["config"],
                "model": r["model"],
                "benign_specificity": r["test_specificity"],
                "malware_precision": r["test_precision"],
                "malware_recall": r["test_recall"],
                "malware_f1": r["test_f1"],
                "tp": r["test_tp"], "tn": r["test_tn"], "fp": r["test_fp"], "fn": r["test_fn"],
            })
    pd.DataFrame(pc_rows).to_csv(OUT_DIR / "per_class_metrics.csv", index=False)

    # Identify best model in Config A and Config B by validation F1
    best_name_a = res_a[res_a["status"] == "COMPLETED"].sort_values("val_f1", ascending=False).iloc[0]["model"]
    best_name_b = res_b[res_b["status"] == "COMPLETED"].sort_values("val_f1", ascending=False).iloc[0]["model"]

    # Feature importance (Random Forest impurity + permutation on validation for best models)
    rf_a = art_a["Random Forest"]["model"]
    rf_b = art_b["Random Forest"]["model"]
    imp_a = pd.DataFrame({"feature": cols_a, "rf_impurity_importance": rf_a.feature_importances_}).sort_values("rf_impurity_importance", ascending=False)
    imp_b = pd.DataFrame({"feature": cols_b, "rf_impurity_importance": rf_b.feature_importances_}).sort_values("rf_impurity_importance", ascending=False)

    perm_a = permutation_importance(art_a[best_name_a]["model"], va_a[cols_a].values, va_a["label"].values, n_repeats=15, random_state=RANDOM_SEED, scoring="f1", n_jobs=-1)
    perm_b = permutation_importance(art_b[best_name_b]["model"], va_b[cols_b].values, va_b["label"].values, n_repeats=15, random_state=RANDOM_SEED, scoring="f1", n_jobs=-1)
    perm_df_a = pd.DataFrame({"feature": cols_a, "perm_importance_mean": perm_a.importances_mean, "perm_importance_std": perm_a.importances_std}).sort_values("perm_importance_mean", ascending=False)
    perm_df_b = pd.DataFrame({"feature": cols_b, "perm_importance_mean": perm_b.importances_mean, "perm_importance_std": perm_b.importances_std}).sort_values("perm_importance_mean", ascending=False)

    imp_a.merge(perm_df_a, on="feature").to_csv(OUT_DIR / "feature_importance_config_a.csv", index=False)
    imp_b.merge(perm_df_b, on="feature").to_csv(OUT_DIR / "feature_importance_config_b.csv", index=False)

    # SHAP TreeExplainer on best tree ensemble (validation set)
    def _compute_shap_df(est, X_mat, cols):
        exp = shap.TreeExplainer(est)
        sv = exp.shap_values(X_mat)
        if isinstance(sv, list):
            sv = sv[1]
        elif getattr(sv, "ndim", 2) == 3:
            sv = sv[:, :, 1]
        mean_abs = np.abs(sv).mean(axis=0)
        return pd.DataFrame({"feature": cols, "mean_abs_shap": mean_abs}).sort_values("mean_abs_shap", ascending=False)

    best_tree_a = res_a[res_a["model"].isin(["Random Forest", "XGBoost", "LightGBM"])].sort_values("val_f1", ascending=False).iloc[0]["model"]
    best_tree_b = res_b[res_b["model"].isin(["Random Forest", "XGBoost", "LightGBM"])].sort_values("val_f1", ascending=False).iloc[0]["model"]
    shap_df_a = _compute_shap_df(art_a[best_tree_a]["model"], va_a[cols_a].values, cols_a)
    shap_df_b = _compute_shap_df(art_b[best_tree_b]["model"], va_b[cols_b].values, cols_b)
    shap_df_a.to_csv(OUT_DIR / "shap_importance_config_a.csv", index=False)
    shap_df_b.to_csv(OUT_DIR / "shap_importance_config_b.csv", index=False)

    # Android version generalization analysis on test set
    full_meta = pd.read_csv(PROJECT_ROOT / "outputs/full/android_static_features.csv", usecols=["sample_id", "android_version"])
    ver_perf_rows = []
    for cfg_name, te_df, art, bname in [("config_a", te_a, art_a, best_name_a), ("config_b", te_b, art_b, best_name_b)]:
        merged = te_df[["sample_id", "label"]].merge(full_meta, on="sample_id", how="left")
        merged["pred"] = art[bname]["test_pred"]
        for ver in sorted(merged["android_version"].unique()):
            sub = merged[merged["android_version"] == ver]
            yt, yp = sub["label"].values, sub["pred"].values
            tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[0, 1]).ravel()
            n_pos = int((yt == 1).sum())
            ver_perf_rows.append({
                "config": cfg_name,
                "model": bname,
                "android_version": ver,
                "test_samples": len(sub),
                "benign_count": int((yt == 0).sum()),
                "malware_count": n_pos,
                "low_sample_warning": n_pos < 15,
                "tp": int(tp), "tn": int(tn), "fp": int(fp), "fn": int(fn),
                "recall": round(float(recall_score(yt, yp, zero_division=0)), 4) if n_pos > 0 else np.nan,
                "precision": round(float(precision_score(yt, yp, zero_division=0)), 4) if (tp + fp) > 0 else np.nan,
                "f1": round(float(f1_score(yt, yp, zero_division=0)), 4) if n_pos > 0 else np.nan,
            })
    pd.DataFrame(ver_perf_rows).to_csv(OUT_DIR / "android_version_performance.csv", index=False)

    # Plots
    plots_dir = OUT_DIR / "plots"

    # 1. ROC & PR curves (Config A and Config B)
    for cfg_name, te_df, art in [("config_a", te_a, art_a), ("config_b", te_b, art_b)]:
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
        for mname, info in art.items():
            fpr_v, tpr_v, _ = roc_curve(te_df["label"].values, info["test_prob"])
            ax1.plot(fpr_v, tpr_v, label=f"{mname} ({info['test_metrics']['roc_auc']:.3f})")
            pr_p, pr_r, _ = precision_recall_curve(te_df["label"].values, info["test_prob"])
            ax2.plot(pr_r, pr_p, label=f"{mname} ({info['test_metrics']['pr_auc']:.3f})")
        ax1.plot([0, 1], [0, 1], "k--", alpha=0.4)
        ax1.set_title(f"ROC Curves ({cfg_name})")
        ax1.set_xlabel("FPR"); ax1.set_ylabel("TPR"); ax1.legend(fontsize=8)
        ax2.set_title(f"Precision-Recall Curves ({cfg_name})")
        ax2.set_xlabel("Recall"); ax2.set_ylabel("Precision"); ax2.legend(fontsize=8)
        plt.tight_layout()
        plt.savefig(plots_dir / f"roc_pr_{cfg_name}.png", dpi=150)
        plt.close(fig)

    # 2. Confusion matrices for best models
    fig, axes = plt.subplots(1, 2, figsize=(9, 4))
    for ax, (cfg_name, bname, art) in zip(axes, [("config_a", best_name_a, art_a), ("config_b", best_name_b, art_b)]):
        tm = art[bname]["test_metrics"]
        cm = np.array([[tm["tn"], tm["fp"]], [tm["fn"], tm["tp"]]])
        ax.imshow(cm, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(cm[i, j]), ha="center", va="center", fontsize=12, fontweight="bold")
        ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Benign", "Pred Malware"]); ax.set_yticklabels(["True Benign", "True Malware"])
        ax.set_title(f"{cfg_name}: {bname}\nF1={tm['f1']:.3f}, AUC={tm['roc_auc']:.3f}")
    plt.tight_layout()
    plt.savefig(plots_dir / "confusion_matrices_best.png", dpi=150)
    plt.close(fig)

    # 3. Model comparison bar chart & training time
    comp_ok = comp_df[comp_df["Status"] == "COMPLETED"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    x = np.arange(len(comp_ok))
    w = 0.35
    ax1.bar(x - w/2, comp_ok["ConfigA_Test_F1"], width=w, label="Config A (with SDK)")
    ax1.bar(x + w/2, comp_ok["ConfigB_Test_F1"], width=w, label="Config B (no SDK)")
    ax1.set_xticks(x); ax1.set_xticklabels(comp_ok["Model"], rotation=20, ha="right", fontsize=8)
    ax1.set_ylim(0, 1.0); ax1.set_ylabel("Test F1"); ax1.set_title("Model Test F1: Config A vs B"); ax1.legend()

    ra_ok = res_a[res_a["status"] == "COMPLETED"]
    rb_ok = res_b[res_b["status"] == "COMPLETED"]
    ax2.bar(x - w/2, ra_ok["train_time_s"], width=w, label="Config A")
    ax2.bar(x + w/2, rb_ok["train_time_s"], width=w, label="Config B")
    ax2.set_xticks(x); ax2.set_xticklabels(ra_ok["model"], rotation=20, ha="right", fontsize=8)
    ax2.set_ylabel("Train Time (s)"); ax2.set_title("Training Time Comparison"); ax2.legend()
    plt.tight_layout()
    plt.savefig(plots_dir / "model_comparison_and_time.png", dpi=150)
    plt.close(fig)

    # 4. Top-20 Feature Importance (Permutation on Validation)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 6))
    top_pa = perm_df_a.head(20).iloc[::-1]
    top_pb = perm_df_b.head(20).iloc[::-1]
    ax1.barh(top_pa["feature"], top_pa["perm_importance_mean"], color="#2b6cb0")
    ax1.set_title(f"Config A Top 20 Permutation Importance ({best_name_a})", fontsize=9)
    ax2.barh(top_pb["feature"], top_pb["perm_importance_mean"], color="#2f855a")
    ax2.set_title(f"Config B Top 20 Permutation Importance ({best_name_b})", fontsize=9)
    plt.tight_layout()
    plt.savefig(plots_dir / "feature_importance_top20.png", dpi=150)
    plt.close(fig)

    (OUT_DIR / "experimental_config.json").write_text(json.dumps({
        "random_seed": RANDOM_SEED,
        "python": platform.python_version(),
        "sklearn": sklearn.__version__,
        "xgboost": xgb.__version__,
        "lightgbm": lgb.__version__,
        "shap": shap.__version__,
        "pandas": pd.__version__,
        "numpy": np.__version__,
        "unavailable_packages": [],
        "best_model_config_a": best_name_a,
        "best_model_config_b": best_name_b,
        "best_tree_shap_a": best_tree_a,
        "best_tree_shap_b": best_tree_b,
        "config_a_features": len(cols_a),
        "config_b_features": len(cols_b),
    }, indent=2), encoding="utf-8")

    print("=== MODEL COMPARISON ===")
    print(comp_df.to_string(index=False))
    print("\nBest A:", best_name_a, "| Best B:", best_name_b)


if __name__ == "__main__":
    run_all()

