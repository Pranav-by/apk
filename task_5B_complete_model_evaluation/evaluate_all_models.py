"""Task 5B: Complete Model Evaluation & Confusion Matrix Analysis.

Reuses saved Task 5 .joblib models and Task 4H preprocessed train/val/test CSVs
without retraining or double-preprocessing. Threshold = 0.5.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=UserWarning)

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

PROJECT_ROOT = Path("/media/pranav/HP P900/apks")
DATA_DIR = PROJECT_ROOT / "task_4H_ml_dataset_construction"
MODELS_DIR = PROJECT_ROOT / "task_5_baseline_ml_experiments" / "models"
OUT_DIR = PROJECT_ROOT / "task_5B_complete_model_evaluation"
THRESHOLD = 0.5

MODEL_SPECS = [
    ("Logistic Regression", "logistic_regression.joblib"),
    ("Decision Tree", "decision_tree.joblib"),
    ("Random Forest", "random_forest.joblib"),
    ("HistGradientBoosting", "histgradientboosting_sklearn.joblib"),
    ("XGBoost", "xgboost.joblib"),
    ("LightGBM", "lightgbm.joblib"),
]


def calc_all_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = THRESHOLD) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "malware_recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "benign_recall": round(float(spec), 4),
        "specificity": round(float(spec), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
    }


def plot_single_cm(cm: np.ndarray, title: str, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(4.2, 3.8))
    ax.imshow(cm, cmap="Blues")
    tags = [["TN", "FP"], ["FN", "TP"]]
    tot_rows = cm.sum(axis=1, keepdims=True)
    for i in range(2):
        for j in range(2):
            pct = 100.0 * cm[i, j] / tot_rows[i, 0] if tot_rows[i, 0] > 0 else 0.0
            ax.text(j, i, f"{tags[i][j]}={cm[i, j]}\n({pct:.1f}%)", ha="center", va="center", fontsize=10, fontweight="bold")
    ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred Benign", "Pred Malware"])
    ax.set_yticklabels(["Actual Benign", "Actual Malware"])
    ax.set_title(title, fontsize=10)
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close(fig)


def run_evaluation() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "plots" / "individual").mkdir(parents=True, exist_ok=True)

    full_ver = pd.read_csv(PROJECT_ROOT / "outputs/full/android_static_features.csv", usecols=["sample_id", "android_version"])

    all_metrics_rows: list[dict[str, Any]] = []
    cm_counts_rows: list[dict[str, Any]] = []
    cm_norm_rows: list[dict[str, Any]] = []
    per_cls_rows: list[dict[str, Any]] = []
    ver_rows: list[dict[str, Any]] = []
    test_pred_dict: dict[str, Any] = {}

    for cfg_name in ("config_a", "config_b"):
        tr = pd.read_csv(DATA_DIR / cfg_name / "train.csv")
        va = pd.read_csv(DATA_DIR / cfg_name / "validation.csv")
        te = pd.read_csv(DATA_DIR / cfg_name / "test.csv")
        feat_cols = [c for c in tr.columns if c not in ("sample_id", "label")]

        if "sample_id" not in test_pred_dict:
            test_pred_dict["sample_id"] = te["sample_id"].values
            test_pred_dict["true_label"] = te["label"].values

        cfg_test_probs: dict[str, np.ndarray] = {}
        cfg_test_cms: list[tuple[str, np.ndarray]] = []

        for model_name, fname in MODEL_SPECS:
            est = joblib.load(MODELS_DIR / cfg_name / fname)

            for split_name, sp_df in [("train", tr), ("validation", va), ("test", te)]:
                y_true = sp_df["label"].values
                y_prob = est.predict_proba(sp_df[feat_cols].values)[:, 1]
                y_pred = (y_prob >= THRESHOLD).astype(int)
                m = calc_all_metrics(y_true, y_prob, THRESHOLD)
                all_metrics_rows.append({"config": cfg_name, "model": model_name, "split": split_name, "threshold": THRESHOLD, **m})

                if split_name == "test":
                    cfg_test_probs[model_name] = y_prob
                    safe_m = model_name.lower().replace(" ", "_")
                    test_pred_dict[f"{cfg_name}_{safe_m}_prob"] = np.round(y_prob, 6)
                    test_pred_dict[f"{cfg_name}_{safe_m}_pred"] = y_pred

                    cm = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
                    cfg_test_cms.append((model_name, cm))
                    plot_single_cm(
                        cm,
                        f"{cfg_name.upper()} — {model_name} (Test, thr=0.5)",
                        OUT_DIR / "plots" / "individual" / f"cm_{cfg_name}_{safe_m}.png",
                    )

                    b_tot = m["tn"] + m["fp"]
                    m_tot = m["fn"] + m["tp"]
                    cm_counts_rows.append({"config": cfg_name, "model": model_name, "TN": m["tn"], "FP": m["fp"], "FN": m["fn"], "TP": m["tp"]})
                    cm_norm_rows.append({
                        "config": cfg_name,
                        "model": model_name,
                        "TN_pct": round(100.0 * m["tn"] / b_tot, 2),
                        "FP_pct": round(100.0 * m["fp"] / b_tot, 2),
                        "FN_pct": round(100.0 * m["fn"] / m_tot, 2),
                        "TP_pct": round(100.0 * m["tp"] / m_tot, 2),
                    })

                    rep = classification_report(y_true, y_pred, target_names=["benign", "malware"], output_dict=True, zero_division=0)
                    for cls_key in ("benign", "malware", "macro avg", "weighted avg"):
                        per_cls_rows.append({
                            "config": cfg_name,
                            "model": model_name,
                            "class_or_avg": cls_key,
                            "precision": round(float(rep[cls_key]["precision"]), 4),
                            "recall": round(float(rep[cls_key]["recall"]), 4),
                            "f1_score": round(float(rep[cls_key]["f1-score"]), 4),
                            "support": int(rep[cls_key]["support"]),
                        })

                    # Android-version breakdown
                    merged_v = te[["sample_id", "label"]].merge(full_ver, on="sample_id", how="left")
                    merged_v["pred"] = y_pred
                    for ver in sorted(merged_v["android_version"].unique()):
                        sub = merged_v[merged_v["android_version"] == ver]
                        yt_v, yp_v = sub["label"].values, sub["pred"].values
                        tn_v, fp_v, fn_v, tp_v = confusion_matrix(yt_v, yp_v, labels=[0, 1]).ravel()
                        n_b, n_m = int((yt_v == 0).sum()), int((yt_v == 1).sum())
                        ver_rows.append({
                            "config": cfg_name,
                            "model": model_name,
                            "android_version": ver,
                            "test_samples": len(sub),
                            "benign_count": n_b,
                            "malware_count": n_m,
                            "tp": int(tp_v), "tn": int(tn_v), "fp": int(fp_v), "fn": int(fn_v),
                            "malware_recall": round(float(tp_v / n_m), 4) if n_m > 0 else np.nan,
                            "benign_recall": round(float(tn_v / n_b), 4) if n_b > 0 else np.nan,
                            "f1": round(float(f1_score(yt_v, yp_v, zero_division=0)), 4) if n_m > 0 else np.nan,
                        })

        # Combined confusion matrix plot for config
        fig, axes = plt.subplots(2, 3, figsize=(13, 8))
        for ax, (mname, cm) in zip(axes.flat, cfg_test_cms):
            ax.imshow(cm, cmap="Blues")
            tags = [["TN", "FP"], ["FN", "TP"]]
            tot_r = cm.sum(axis=1, keepdims=True)
            for i in range(2):
                for j in range(2):
                    pct = 100.0 * cm[i, j] / tot_r[i, 0]
                    ax.text(j, i, f"{tags[i][j]}={cm[i, j]}\n({pct:.1f}%)", ha="center", va="center", fontsize=9, fontweight="bold")
            ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
            ax.set_xticklabels(["Pred B", "Pred M"]); ax.set_yticklabels(["Act B", "Act M"])
            ax.set_title(mname, fontsize=10)
        plt.suptitle(f"Test Confusion Matrices — {cfg_name.upper()} (threshold={THRESHOLD})", fontsize=12)
        plt.tight_layout()
        plt.savefig(OUT_DIR / f"confusion_matrices_{cfg_name}.png", dpi=150)
        plt.close(fig)

        # ROC curves
        fig, ax = plt.subplots(figsize=(6.5, 5))
        for mname, yp in cfg_test_probs.items():
            fpr_v, tpr_v, _ = roc_curve(te["label"].values, yp)
            auc_v = roc_auc_score(te["label"].values, yp)
            ax.plot(fpr_v, tpr_v, label=f"{mname} (AUC={auc_v:.4f})")
        ax.plot([0, 1], [0, 1], "k--", alpha=0.4)
        ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
        ax.set_title(f"Test ROC Curves — {cfg_name.upper()}"); ax.legend(fontsize=8)
        plt.tight_layout()
        plt.savefig(OUT_DIR / f"roc_curves_{cfg_name}.png", dpi=150)
        plt.close(fig)

        # PR curves
        fig, ax = plt.subplots(figsize=(6.5, 5))
        for mname, yp in cfg_test_probs.items():
            pr_p, pr_r, _ = precision_recall_curve(te["label"].values, yp)
            ap_v = average_precision_score(te["label"].values, yp)
            ax.plot(pr_r, pr_p, label=f"{mname} (PR-AUC={ap_v:.4f})")
        ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
        ax.set_title(f"Test Precision-Recall Curves — {cfg_name.upper()}"); ax.legend(fontsize=8)
        plt.tight_layout()
        plt.savefig(OUT_DIR / f"precision_recall_curves_{cfg_name}.png", dpi=150)
        plt.close(fig)

    metrics_df = pd.DataFrame(all_metrics_rows)
    metrics_df[metrics_df["config"] == "config_a"].to_csv(OUT_DIR / "complete_metrics_config_a.csv", index=False)
    metrics_df[metrics_df["config"] == "config_b"].to_csv(OUT_DIR / "complete_metrics_config_b.csv", index=False)

    # Complete model comparison (test + validation F1/ROC-AUC)
    te_a = metrics_df[(metrics_df["config"] == "config_a") & (metrics_df["split"] == "test")].set_index("model")
    va_a = metrics_df[(metrics_df["config"] == "config_a") & (metrics_df["split"] == "validation")].set_index("model")
    te_b = metrics_df[(metrics_df["config"] == "config_b") & (metrics_df["split"] == "test")].set_index("model")
    va_b = metrics_df[(metrics_df["config"] == "config_b") & (metrics_df["split"] == "validation")].set_index("model")

    comp_rows = []
    for mname, _ in MODEL_SPECS:
        comp_rows.append({
            "Model": mname,
            "ConfigA_Val_F1": va_a.loc[mname, "f1"],
            "ConfigA_Test_Acc": te_a.loc[mname, "accuracy"],
            "ConfigA_Test_Prec": te_a.loc[mname, "precision"],
            "ConfigA_Test_MalRecall": te_a.loc[mname, "malware_recall"],
            "ConfigA_Test_BenRecall": te_a.loc[mname, "benign_recall"],
            "ConfigA_Test_F1": te_a.loc[mname, "f1"],
            "ConfigA_Test_ROC_AUC": te_a.loc[mname, "roc_auc"],
            "ConfigA_Test_PR_AUC": te_a.loc[mname, "pr_auc"],
            "ConfigA_Test_MCC": te_a.loc[mname, "mcc"],
            "ConfigB_Val_F1": va_b.loc[mname, "f1"],
            "ConfigB_Test_Acc": te_b.loc[mname, "accuracy"],
            "ConfigB_Test_Prec": te_b.loc[mname, "precision"],
            "ConfigB_Test_MalRecall": te_b.loc[mname, "malware_recall"],
            "ConfigB_Test_BenRecall": te_b.loc[mname, "benign_recall"],
            "ConfigB_Test_F1": te_b.loc[mname, "f1"],
            "ConfigB_Test_ROC_AUC": te_b.loc[mname, "roc_auc"],
            "ConfigB_Test_PR_AUC": te_b.loc[mname, "pr_auc"],
            "ConfigB_Test_MCC": te_b.loc[mname, "mcc"],
        })
    comp_df = pd.DataFrame(comp_rows)
    comp_df.to_csv(OUT_DIR / "complete_model_comparison.csv", index=False)

    pd.DataFrame(cm_counts_rows).to_csv(OUT_DIR / "confusion_matrix_counts.csv", index=False)
    pd.DataFrame(cm_norm_rows).to_csv(OUT_DIR / "confusion_matrix_normalized.csv", index=False)
    pd.DataFrame(per_cls_rows).to_csv(OUT_DIR / "per_class_classification_report.csv", index=False)
    pd.DataFrame(ver_rows).to_csv(OUT_DIR / "android_version_metrics.csv", index=False)
    pd.DataFrame(test_pred_dict).to_csv(OUT_DIR / "test_predictions_all_models.csv", index=False)

    # Combined metric comparison plot
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
    x = np.arange(len(comp_df))
    w = 0.36
    for ax, col_a, col_b, title in [
        (axes[0], "ConfigA_Test_F1", "ConfigB_Test_F1", "Test F1-Score"),
        (axes[1], "ConfigA_Test_ROC_AUC", "ConfigB_Test_ROC_AUC", "Test ROC-AUC"),
        (axes[2], "ConfigA_Test_MalRecall", "ConfigB_Test_MalRecall", "Test Malware Recall"),
    ]:
        ax.bar(x - w / 2, comp_df[col_a], width=w, label="Config A")
        ax.bar(x + w / 2, comp_df[col_b], width=w, label="Config B")
        ax.set_xticks(x); ax.set_xticklabels(comp_df["Model"], rotation=25, ha="right", fontsize=8)
        ax.set_ylim(0, 1.0); ax.set_title(title); ax.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "model_metric_comparison.png", dpi=150)
    plt.close(fig)

    print("Evaluation complete: 12 model/config combinations evaluated on train, val, test.")
    print(comp_df[["Model", "ConfigA_Val_F1", "ConfigA_Test_F1", "ConfigA_Test_ROC_AUC", "ConfigB_Val_F1", "ConfigB_Test_F1", "ConfigB_Test_ROC_AUC"]].to_string(index=False))


if __name__ == "__main__":
    run_evaluation()

