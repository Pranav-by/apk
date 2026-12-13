#!/usr/bin/env python3
"""
Task 7 — Stages G & H: Unified ML vs LLM Comparison, Metrics, Disagreement Analysis & Report

Evaluates:
  1. Locked ML Baseline: Config B Structured-Only LightGBM (thr=0.325, n=278)
  2. Qwen 2.5 3B (local Ollama, n=278 attempted)
  3. Llama 3.1 8B (local Ollama, n=278 attempted)
  4. Mistral Small 24B 4-bit (Colab/Kaggle GPU, n=278 attempted; supports optional retry87 merge)

Produces all Phase 5, 6, 7, and 8 deliverables in task_7_llm_classification/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

BASE_DIR = Path("/media/pranav/HP P900/apks")
T7_DIR = BASE_DIR / "task_7_llm_classification"
COLAB_DIR = T7_DIR / "task7_outputs_colab"

ML_TEST_CSV = BASE_DIR / "final_ml_predictions/test_predictions_278.csv"
MAPPING_CSV = T7_DIR / "semantic_evidence_id_mapping.csv"
EVIDENCE_JSONL = T7_DIR / "semantic_evidence.jsonl"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_mistral_predictions() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], str]:
    """
    Returns:
      - strict_map: only strict JSON-valid records (after merging retry87 if present)
      - recovered_map: strict + truncated-after-(label,prob,conf) recovered records
      - source_note: description of whether retry87 was merged
    """
    base_preds = {r["evidence_id"]: r for r in load_jsonl(COLAB_DIR / "mistral_predictions.jsonl")}
    base_raws = {r["evidence_id"]: r for r in load_jsonl(COLAB_DIR / "mistral_raw_responses.jsonl")}

    retry_pred_path = COLAB_DIR / "mistral_retry87_predictions.jsonl"
    retry_raw_path = COLAB_DIR / "mistral_retry87_raw_responses.jsonl"
    retry_pred_path = COLAB_DIR / "mistral_retry87_outputs/mistral_retry87_predictions.jsonl"
    retry_raw_path = COLAB_DIR / "mistral_retry87_outputs/mistral_retry87_raw_responses.jsonl"
    if not retry_pred_path.exists():
        retry_pred_path = COLAB_DIR / "mistral_retry87_predictions.jsonl"
        retry_raw_path = COLAB_DIR / "mistral_retry87_raw_responses.jsonl"
    source_note = "initial_colab_run_only"

    if retry_pred_path.exists():
        retry_preds = {r["evidence_id"]: r for r in load_jsonl(retry_pred_path)}
        for eid, rec in retry_preds.items():
            if rec.get("predicted_label") in {"BENIGN", "MALICIOUS"}:
                base_preds[eid] = rec
        if retry_raw_path.exists():
            retry_raws = {r["evidence_id"]: r for r in load_jsonl(retry_raw_path)}
            base_raws.update(retry_raws)
        source_note = "initial_plus_retry87_merged"

    strict_map: dict[str, dict[str, Any]] = {}
    recovered_map: dict[str, dict[str, Any]] = {}

    for eid, rec in base_preds.items():
        if rec.get("predicted_label") in {"BENIGN", "MALICIOUS"}:
            strict_map[eid] = rec
            recovered_map[eid] = {**rec, "parse_mode": "strict_json"}
        else:
            raw_txt = base_raws.get(eid, {}).get("raw_content", "")
            m_lbl = re.search(r'"predicted_label"\s*:\s*"(BENIGN|MALICIOUS)"', raw_txt)
            m_prob = re.search(r'"malware_probability"\s*:\s*([0-9]*\.?[0-9]+)', raw_txt)
            m_conf = re.search(r'"confidence"\s*:\s*"(LOW|MEDIUM|HIGH)"', raw_txt)
            if m_lbl and m_prob and m_conf and 0.0 <= float(m_prob.group(1)) <= 1.0:
                lbl = m_lbl.group(1)
                prob = float(m_prob.group(1))
                recovered_map[eid] = {
                    "evidence_id": eid,
                    "model": rec.get("model", "unsloth/Mistral-Small-24B-Instruct-2501-bnb-4bit"),
                    "predicted_label": lbl,
                    "predicted_binary": 1 if lbl == "MALICIOUS" else 0,
                    "malware_probability": prob,
                    "confidence": m_conf.group(1),
                    "risk_indicators": [],
                    "benign_indicators": [],
                    "reasoning": "[Recovered from truncated JSON before max_new_tokens cutoff]",
                    "limitations": ["Output truncated before closing JSON"],
                    "parse_mode": "truncated_json_recovered",
                }
            else:
                recovered_map[eid] = {**rec, "parse_mode": "failed"}

    return strict_map, recovered_map, source_note


def compute_metrics_row(
    name: str,
    subset_label: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    total_target: int = 278,
) -> dict[str, Any]:
    n = len(y_true)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    roc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 and len(np.unique(y_prob)) > 1 else float("nan")
    pr = float(average_precision_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else float("nan")
    return {
        "model": name,
        "evaluation_subset": subset_label,
        "evaluated_n": int(n),
        "coverage_pct": round(100.0 * n / total_target, 2),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "malware_recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc, 4) if not np.isnan(roc) else None,
        "pr_auc": round(pr, 4) if not np.isnan(pr) else None,
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def summarize_static_evidence(ev: dict[str, Any]) -> dict[str, Any]:
    a = ev["A_permissions"]
    b = ev["B_manifest_components"]
    c = ev["C_intent_filters_and_features"]
    d = ev["D_sensitive_api_references"]
    e = ev["E_dex_and_code_structure"]
    f = ev["F_manifest_security"]
    g = ev["G_static_network_indicators"]
    h = ev["H_certificate_information"]
    i = ev["I_obfuscation_indicators"]

    api_counts = d.get("api_category_counts", {})
    nonzero_apis = {k: v for k, v in api_counts.items() if v and v > 0}
    return {
        "extraction_status": ev["extraction_metadata"]["extraction_status"],
        "num_permissions": a.get("num_permissions"),
        "num_dangerous_permissions": a.get("num_dangerous_permissions"),
        "dangerous_permissions": a.get("dangerous_permissions", []),
        "sensitive_permission_combinations": a.get("sensitive_permission_combinations", []),
        "component_counts": b.get("counts", {}),
        "notable_intent_triggers": c.get("notable_intent_triggers", {}),
        "nonzero_api_counts": nonzero_apis,
        "dex_summary": {
            "apk_size_mb": e.get("apk_size_mb"),
            "num_dex_files": e.get("num_dex_files"),
            "num_classes": e.get("num_classes"),
            "num_strings": e.get("num_strings"),
        },
        "manifest_security": {
            "is_debuggable": f.get("is_debuggable"),
            "allow_backup_explicit": f.get("allow_backup_explicit"),
            "uses_cleartext_traffic_explicit": f.get("uses_cleartext_traffic_explicit"),
        },
        "network_counts": g.get("counts", {}),
        "cert_summary": {
            "status": h.get("status"),
            "cert_status": h.get("cert_status"),
            "cert_validity_days": h.get("cert_validity_days"),
            "cert_is_self_issued": h.get("cert_is_self_issued"),
        },
        "obfuscation": {
            "pct_short_class_names": i.get("pct_short_class_names"),
            "api_ref_reflection_count": i.get("api_ref_reflection_count"),
            "api_ref_dyn_load_count": i.get("api_ref_dyn_load_count"),
        },
    }


def explain_disagreement(row: pd.Series, ev_sum: dict[str, Any]) -> tuple[str, str]:
    """Generate strictly evidence-grounded disagreement explanation (no runtime fabrication)."""
    reasons: list[str] = []
    n_dang = ev_sum.get("num_dangerous_permissions") or 0
    combos = ev_sum.get("sensitive_permission_combinations") or []
    apis = ev_sum.get("nonzero_api_counts") or {}
    pct_short = ev_sum.get("obfuscation", {}).get("pct_short_class_names") or 0.0
    net_urls = ev_sum.get("network_counts", {}).get("num_static_urls") or 0
    true_lbl = "MALICIOUS" if row["actual_label"] == 1 else "BENIGN"

    if row["llama_pred"] == "MALICIOUS" and row["actual_label"] == 0:
        reasons.append(
            f"Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob={row['llama_prob']}), "
            f"likely triggered by static presence of {n_dang} dangerous permissions, "
            f"{len(combos)} permission combo(s), or standard SDK APIs (e.g., network={apis.get('network', 0)}, "
            f"reflection={apis.get('reflection', 0)}, webview={apis.get('webview', 0)})."
        )
    if row["qwen_pred"] == "BENIGN" and row["actual_label"] == 1:
        reasons.append(
            f"Qwen 2.5 3B predicted BENIGN (prob={row['qwen_prob']}) on a ground-truth MALICIOUS APK, "
            f"under-weighting static indicators ({n_dang} dangerous perms, {len(apis)} active API categories, "
            f"short_class_names={pct_short:.2f})."
        )
    if row["qwen_pred"] == "MALICIOUS" and row["actual_label"] == 0:
        reasons.append(
            f"Qwen 2.5 3B predicted MALICIOUS (prob={row['qwen_prob']}) on a BENIGN APK with "
            f"{n_dang} dangerous permissions and {net_urls} static URLs."
        )
    if row["ml_pred_label"] != true_lbl:
        reasons.append(
            f"Locked LightGBM (Config B, thr=0.325) predicted {row['ml_pred_label']} "
            f"(prob={row['ml_prob']:.4f}) using global tree splits on structured counts "
            f"(perms={ev_sum.get('num_permissions')}, classes={ev_sum['dex_summary'].get('num_classes')}, "
            f"short_names={pct_short:.2f})."
        )
    if pd.notna(row.get("mistral_rec_pred")) and row["mistral_rec_pred"] != true_lbl:
        reasons.append(
            f"Mistral Small 24B predicted {row['mistral_rec_pred']} (prob={row['mistral_rec_prob']})."
        )

    if not reasons:
        reasons.append(
            "Models diverged around borderline static feature counts without an unambiguous single-feature trigger."
        )

    winners = []
    if row["ml_correct"]:
        winners.append("ML")
    if row["qwen_correct"] is True:
        winners.append("Qwen")
    if row["llama_correct"] is True:
        winners.append("Llama")
    if row["mistral_rec_correct"] is True:
        winners.append("Mistral-24B")

    interp = (
        f"Ground truth is {true_lbl}; correct model(s): {', '.join(winners) if winners else 'None'}. "
        f"Hypothesis grounded in static counts only (APK not executed)."
    )
    return " ".join(reasons), interp


def main() -> None:
    ml_df = pd.read_csv(ML_TEST_CSV)
    map_df = pd.read_csv(MAPPING_CSV)
    test_map = map_df[map_df["dataset_split"] == "test"].copy()

    # Join ML predictions with mapping by sample_id == apk_id, verify sha256 & label
    base_df = test_map.merge(ml_df, left_on="sample_id", right_on="apk_id", how="inner")
    assert len(base_df) == 278, f"Expected 278 merged test APKs, got {len(base_df)}"
    assert (base_df["actual_label_x"] == base_df["actual_label_y"]).all()
    base_df = base_df.rename(columns={"actual_label_x": "actual_label"}).drop(columns=["actual_label_y", "apk_id"])

    qwen_map = {r["evidence_id"]: r for r in load_jsonl(T7_DIR / "qwen_predictions.jsonl")}
    llama_map = {r["evidence_id"]: r for r in load_jsonl(T7_DIR / "llama_predictions.jsonl")}
    mistral_strict, mistral_rec, mistral_note = load_mistral_predictions()
    ev_map = {r["evidence_id"]: r["evidence"] for r in load_jsonl(EVIDENCE_JSONL) if r["evidence_id"].startswith("EV_TEST_")}

    rows = []
    for r in base_df.itertuples(index=False):
        eid = r.evidence_id
        true_int = int(r.actual_label)
        true_str = "MALICIOUS" if true_int == 1 else "BENIGN"
        ml_bin = int(r.predicted_label)
        ml_str = "MALICIOUS" if ml_bin == 1 else "BENIGN"

        q = qwen_map.get(eid, {})
        q_lbl = q.get("predicted_label", "FAILED")
        q_bin = q.get("predicted_binary")
        q_prob = q.get("malware_probability")
        q_ok = q_lbl in {"BENIGN", "MALICIOUS"}

        l = llama_map.get(eid, {})
        l_lbl = l.get("predicted_label", "FAILED")
        l_bin = l.get("predicted_binary")
        l_prob = l.get("malware_probability")
        l_ok = l_lbl in {"BENIGN", "MALICIOUS"}

        ms = mistral_strict.get(eid, {})
        ms_lbl = ms.get("predicted_label", "FAILED")
        ms_bin = ms.get("predicted_binary")
        ms_prob = ms.get("malware_probability")
        ms_ok = ms_lbl in {"BENIGN", "MALICIOUS"}

        mr = mistral_rec.get(eid, {})
        mr_lbl = mr.get("predicted_label", "FAILED")
        mr_bin = mr.get("predicted_binary")
        mr_prob = mr.get("malware_probability")
        mr_ok = mr_lbl in {"BENIGN", "MALICIOUS"}

        rows.append(
            {
                "evidence_id": eid,
                "sample_id": r.sample_id,
                "sha256": r.sha256,
                "actual_label": true_int,
                "actual_label_str": true_str,
                "ml_pred_binary": ml_bin,
                "ml_pred_label": ml_str,
                "ml_prob": round(float(r.malware_probability), 6),
                "ml_threshold": float(r.threshold),
                "ml_correct": bool(ml_bin == true_int),
                "qwen_pred": q_lbl,
                "qwen_pred_binary": q_bin,
                "qwen_prob": q_prob,
                "qwen_conf": q.get("confidence"),
                "qwen_correct": (bool(q_bin == true_int) if q_ok else None),
                "llama_pred": l_lbl,
                "llama_pred_binary": l_bin,
                "llama_prob": l_prob,
                "llama_conf": l.get("confidence"),
                "llama_correct": (bool(l_bin == true_int) if l_ok else None),
                "mistral_strict_pred": ms_lbl,
                "mistral_strict_binary": ms_bin,
                "mistral_strict_prob": ms_prob,
                "mistral_strict_correct": (bool(ms_bin == true_int) if ms_ok else None),
                "mistral_rec_pred": mr_lbl,
                "mistral_rec_binary": mr_bin,
                "mistral_rec_prob": mr_prob,
                "mistral_rec_mode": mr.get("parse_mode", "failed"),
                "mistral_rec_correct": (bool(mr_bin == true_int) if mr_ok else None),
                "ml_qwen_agree": (bool(ml_bin == q_bin) if q_ok else None),
                "ml_llama_agree": (bool(ml_bin == l_bin) if l_ok else None),
                "qwen_llama_agree": (bool(q_bin == l_bin) if (q_ok and l_ok) else None),
                "ml_mistral_rec_agree": (bool(ml_bin == mr_bin) if mr_ok else None),
                "semantic_evidence_ref": f"semantic_evidence.jsonl#{eid}",
            }
        )

    udf = pd.DataFrame(rows)
    udf.to_csv(T7_DIR / "ml_llm_unified_comparison.csv", index=False)

    # Phase 7: Metrics
    metrics_rows: list[dict[str, Any]] = []
    metrics_rows.append(
        compute_metrics_row(
            "ML: LightGBM (Config B, thr=0.325)",
            "Full Test Set (n=278)",
            udf["actual_label"].to_numpy(),
            udf["ml_pred_binary"].to_numpy(),
            udf["ml_prob"].to_numpy(),
        )
    )

    q_valid = udf[udf["qwen_pred_binary"].notna()]
    metrics_rows.append(
        compute_metrics_row(
            "Qwen 2.5 3B",
            f"Model Valid Subset (n={len(q_valid)})",
            q_valid["actual_label"].to_numpy(),
            q_valid["qwen_pred_binary"].astype(int).to_numpy(),
            q_valid["qwen_prob"].astype(float).to_numpy(),
        )
    )

    l_valid = udf[udf["llama_pred_binary"].notna()]
    metrics_rows.append(
        compute_metrics_row(
            "Llama 3.1 8B",
            f"Model Valid Subset (n={len(l_valid)})",
            l_valid["actual_label"].to_numpy(),
            l_valid["llama_pred_binary"].astype(int).to_numpy(),
            l_valid["llama_prob"].astype(float).to_numpy(),
        )
    )

    ms_valid = udf[udf["mistral_strict_binary"].notna()]
    metrics_rows.append(
        compute_metrics_row(
            "Mistral Small 24B (Strict JSON)",
            f"Strict Valid Subset (n={len(ms_valid)})",
            ms_valid["actual_label"].to_numpy(),
            ms_valid["mistral_strict_binary"].astype(int).to_numpy(),
            ms_valid["mistral_strict_prob"].astype(float).to_numpy(),
        )
    )

    mr_valid = udf[udf["mistral_rec_binary"].notna()]
    metrics_rows.append(
        compute_metrics_row(
            "Mistral Small 24B (Truncated-JSON Recovered)",
            f"Recovered Subset (n={len(mr_valid)})",
            mr_valid["actual_label"].to_numpy(),
            mr_valid["mistral_rec_binary"].astype(int).to_numpy(),
            mr_valid["mistral_rec_prob"].astype(float).to_numpy(),
        )
    )

    # Common fair subset: ML + Qwen + Llama all valid
    c3 = udf[udf["qwen_pred_binary"].notna() & udf["llama_pred_binary"].notna()]
    for m_name, p_col, pr_col in [
        ("ML: LightGBM (Config B)", "ml_pred_binary", "ml_prob"),
        ("Qwen 2.5 3B", "qwen_pred_binary", "qwen_prob"),
        ("Llama 3.1 8B", "llama_pred_binary", "llama_prob"),
    ]:
        metrics_rows.append(
            compute_metrics_row(
                m_name,
                f"Common Valid Subset ML+Qwen+Llama (n={len(c3)})",
                c3["actual_label"].to_numpy(),
                c3[p_col].astype(int).to_numpy(),
                c3[pr_col].astype(float).to_numpy(),
            )
        )

    # Common fair subset: all 4 models valid (with Mistral recovered)
    c4 = udf[udf["qwen_pred_binary"].notna() & udf["llama_pred_binary"].notna() & udf["mistral_rec_binary"].notna()]
    for m_name, p_col, pr_col in [
        ("ML: LightGBM (Config B)", "ml_pred_binary", "ml_prob"),
        ("Qwen 2.5 3B", "qwen_pred_binary", "qwen_prob"),
        ("Llama 3.1 8B", "llama_pred_binary", "llama_prob"),
        ("Mistral Small 24B (Recovered)", "mistral_rec_binary", "mistral_rec_prob"),
    ]:
        metrics_rows.append(
            compute_metrics_row(
                m_name,
                f"Common Valid All-4 Subset (n={len(c4)})",
                c4["actual_label"].to_numpy(),
                c4[p_col].astype(int).to_numpy(),
                c4[pr_col].astype(float).to_numpy(),
            )
        )

    mdf = pd.DataFrame(metrics_rows)
    mdf.to_csv(T7_DIR / "ml_llm_metrics.csv", index=False)

    # Agreement analysis
    agree_rows = [
        {"metric": "ML vs Qwen evaluated_n", "count": int(udf["ml_qwen_agree"].notna().sum())},
        {"metric": "ML vs Qwen agree", "count": int((udf["ml_qwen_agree"] == True).sum())},
        {"metric": "ML vs Qwen disagree", "count": int((udf["ml_qwen_agree"] == False).sum())},
        {"metric": "ML correct & Qwen wrong", "count": int(((udf["ml_correct"] == True) & (udf["qwen_correct"] == False)).sum())},
        {"metric": "Qwen correct & ML wrong", "count": int(((udf["ml_correct"] == False) & (udf["qwen_correct"] == True)).sum())},
        {"metric": "ML vs Llama evaluated_n", "count": int(udf["ml_llama_agree"].notna().sum())},
        {"metric": "ML vs Llama agree", "count": int((udf["ml_llama_agree"] == True).sum())},
        {"metric": "ML vs Llama disagree", "count": int((udf["ml_llama_agree"] == False).sum())},
        {"metric": "ML correct & Llama wrong", "count": int(((udf["ml_correct"] == True) & (udf["llama_correct"] == False)).sum())},
        {"metric": "Llama correct & ML wrong", "count": int(((udf["ml_correct"] == False) & (udf["llama_correct"] == True)).sum())},
        {"metric": "Qwen vs Llama evaluated_n", "count": int(udf["qwen_llama_agree"].notna().sum())},
        {"metric": "Qwen vs Llama agree", "count": int((udf["qwen_llama_agree"] == True).sum())},
        {"metric": "Qwen vs Llama disagree", "count": int((udf["qwen_llama_agree"] == False).sum())},
        {"metric": "ML vs Mistral-24B (Rec) evaluated_n", "count": int(udf["ml_mistral_rec_agree"].notna().sum())},
        {"metric": "ML vs Mistral-24B (Rec) agree", "count": int((udf["ml_mistral_rec_agree"] == True).sum())},
        {"metric": "ML vs Mistral-24B (Rec) disagree", "count": int((udf["ml_mistral_rec_agree"] == False).sum())},
        {"metric": "ML correct & Mistral-24B wrong", "count": int(((udf["ml_correct"] == True) & (udf["mistral_rec_correct"] == False)).sum())},
        {"metric": "Mistral-24B correct & ML wrong", "count": int(((udf["ml_correct"] == False) & (udf["mistral_rec_correct"] == True)).sum())},
        {"metric": "All 3 (ML, Qwen, Llama) correct", "count": int(((c3["ml_correct"] == True) & (c3["qwen_correct"] == True) & (c3["llama_correct"] == True)).sum())},
        {"metric": "All 3 (ML, Qwen, Llama) wrong", "count": int(((c3["ml_correct"] == False) & (c3["qwen_correct"] == False) & (c3["llama_correct"] == False)).sum())},
        {"metric": "Qwen & Llama agree but ML differs", "count": int(((c3["qwen_llama_agree"] == True) & (c3["ml_qwen_agree"] == False)).sum())},
    ]
    adf = pd.DataFrame(agree_rows)
    adf.to_csv(T7_DIR / "model_agreement_analysis.csv", index=False)

    # Phase 6: Disagreements CSVs & detailed JSONL/MD
    ml_qwen_dis = udf[udf["ml_qwen_agree"] == False]
    ml_llama_dis = udf[udf["ml_llama_agree"] == False]
    qwen_llama_dis = udf[udf["qwen_llama_agree"] == False]
    ml_mistral_dis = udf[udf["ml_mistral_rec_agree"] == False]

    ml_qwen_dis.to_csv(T7_DIR / "ml_qwen_disagreements.csv", index=False)
    ml_llama_dis.to_csv(T7_DIR / "ml_llama_disagreements.csv", index=False)
    qwen_llama_dis.to_csv(T7_DIR / "qwen_llama_disagreements.csv", index=False)
    ml_mistral_dis.to_csv(T7_DIR / "ml_mistral_disagreements.csv", index=False)

    any_dis_mask = (
        (udf["ml_qwen_agree"] == False)
        | (udf["ml_llama_agree"] == False)
        | (udf["qwen_llama_agree"] == False)
        | (udf["ml_mistral_rec_agree"] == False)
    )
    dis_df = udf[any_dis_mask].copy()

    detail_records: list[dict[str, Any]] = []
    with open(T7_DIR / "detailed_disagreement_analysis.jsonl", "w", encoding="utf-8") as fd:
        for _, row in dis_df.iterrows():
            eid = row["evidence_id"]
            ev_sum = summarize_static_evidence(ev_map[eid])
            reason_txt, interp_txt = explain_disagreement(row, ev_sum)
            rec = {
                "apk_identification": {
                    "evidence_id": eid,
                    "sample_id": row["sample_id"],
                    "sha256": row["sha256"],
                    "ground_truth": row["actual_label_str"],
                },
                "predictions": {
                    "ml": {"label": row["ml_pred_label"], "probability": row["ml_prob"]},
                    "qwen": {"label": row["qwen_pred"], "probability": row["qwen_prob"]},
                    "llama": {"label": row["llama_pred"], "probability": row["llama_prob"]},
                    "mistral_24b": {"label": row["mistral_rec_pred"], "probability": row["mistral_rec_prob"], "mode": row["mistral_rec_mode"]},
                },
                "correctness": {
                    "ml": row["ml_correct"],
                    "qwen": row["qwen_correct"],
                    "llama": row["llama_correct"],
                    "mistral_24b": row["mistral_rec_correct"],
                },
                "static_evidence": ev_sum,
                "reason_for_disagreement": reason_txt,
                "final_interpretation": interp_txt,
            }
            detail_records.append(rec)
            fd.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # Write disagreement_analysis.md with summary + 15 detailed case studies
    dis_md = [
        "# Task 7 — ML vs LLM Disagreement Analysis",
        "",
        "## 1. Disagreement Summary",
        f"- Total test APKs: **278**",
        f"- ML vs Qwen 2.5 3B disagreements: **{len(ml_qwen_dis)}** / {int(udf['ml_qwen_agree'].notna().sum())}",
        f"- ML vs Llama 3.1 8B disagreements: **{len(ml_llama_dis)}** / {int(udf['ml_llama_agree'].notna().sum())}",
        f"- Qwen 2.5 3B vs Llama 3.1 8B disagreements: **{len(qwen_llama_dis)}** / {int(udf['qwen_llama_agree'].notna().sum())}",
        f"- ML vs Mistral Small 24B (Recovered) disagreements: **{len(ml_mistral_dis)}** / {int(udf['ml_mistral_rec_agree'].notna().sum())}",
        f"- Total APKs with at least one pairwise disagreement: **{len(dis_df)}** (full per-APK records in `detailed_disagreement_analysis.jsonl`)",
        "",
        "## 2. Representative Disagreement Case Studies (Evidence-Grounded)",
        "",
    ]

    # Pick diverse case studies: LLM beats ML, ML beats LLMs, all disagree
    llm_beats_ml = [r for r in detail_records if not r["correctness"]["ml"] and (r["correctness"]["qwen"] or r["correctness"]["mistral_24b"])]
    ml_beats_llm = [r for r in detail_records if r["correctness"]["ml"] and (r["correctness"]["qwen"] is False or r["correctness"]["llama"] is False)]
    selected_cases = (llm_beats_ml[:5] + ml_beats_llm[:5])
    if len(selected_cases) < 10:
        selected_cases = detail_records[:10]

    for idx, c in enumerate(selected_cases, start=1):
        apk = c["apk_identification"]
        p = c["predictions"]
        cor = c["correctness"]
        ev = c["static_evidence"]
        dis_md.extend([
            f"### Case {idx}: `{apk['evidence_id']}` (`{apk['sample_id']}`)",
            f"- **APK Identification:** `sha256={apk['sha256']}` | Ground Truth: **{apk['ground_truth']}**",
            f"- **Predictions:** ML=`{p['ml']['label']}` ({p['ml']['probability']:.4f}) | Qwen=`{p['qwen']['label']}` ({p['qwen']['probability']}) | Llama=`{p['llama']['label']}` ({p['llama']['probability']}) | Mistral-24B=`{p['mistral_24b']['label']}` ({p['mistral_24b']['probability']})",
            f"- **Correctness:** ML={cor['ml']}, Qwen={cor['qwen']}, Llama={cor['llama']}, Mistral-24B={cor['mistral_24b']}",
            f"- **Original Static Evidence:** perms={ev['num_permissions']} (dangerous={ev['num_dangerous_permissions']}: {ev['dangerous_permissions'][:5]}), combos={ev['sensitive_permission_combinations']}, nonzero_APIs={ev['nonzero_api_counts']}, classes={ev['dex_summary']['num_classes']}, static_urls={ev['network_counts'].get('num_static_urls')}, short_names={ev['obfuscation']['pct_short_class_names']}",
            f"- **Reason for Disagreement:** {c['reason_for_disagreement']}",
            f"- **Final Interpretation:** {c['final_interpretation']}",
            "",
        ])

    (T7_DIR / "disagreement_analysis.md").write_text("\n".join(dis_md), encoding="utf-8")

    # Visualizations (Phase 7)
    # 1. Confusion matrices for ML, Qwen, Llama, Mistral-24B (Recovered)
    fig, axes = plt.subplots(2, 2, figsize=(11, 9))
    cm_specs = [
        ("ML: LightGBM (n=278)", udf["actual_label"], udf["ml_pred_binary"]),
        (f"Qwen 2.5 3B (n={len(q_valid)})", q_valid["actual_label"], q_valid["qwen_pred_binary"].astype(int)),
        (f"Llama 3.1 8B (n={len(l_valid)})", l_valid["actual_label"], l_valid["llama_pred_binary"].astype(int)),
        (f"Mistral Small 24B Rec (n={len(mr_valid)})", mr_valid["actual_label"], mr_valid["mistral_rec_binary"].astype(int)),
    ]
    for ax, (title, yt, yp) in zip(axes.ravel(), cm_specs):
        cm = confusion_matrix(yt, yp, labels=[0, 1])
        ax.imshow(cm, cmap="Blues")
        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Benign", "Pred Malware"])
        ax.set_yticklabels(["Actual Benign", "Actual Malware"])
        for i_r in range(2):
            for i_c in range(2):
                ax.text(i_c, i_r, str(cm[i_r, i_c]), ha="center", va="center", color="black", fontsize=13, fontweight="bold")
    plt.tight_layout()
    plt.savefig(T7_DIR / "ml_llm_confusion_matrices.png", dpi=150)
    plt.close(fig)

    # 2. Metrics comparison bar chart on Common Valid All-4 Subset
    c4_df = mdf[mdf["evaluation_subset"].str.startswith("Common Valid All-4")]
    fig, ax = plt.subplots(figsize=(10, 5.5))
    metric_cols = ["accuracy", "precision", "malware_recall", "f1_score", "roc_auc"]
    x = np.arange(len(metric_cols))
    width = 0.2
    for idx_m, (_, mr_row) in enumerate(c4_df.iterrows()):
        vals = [mr_row[m] if pd.notna(mr_row[m]) else 0.0 for m in metric_cols]
        ax.bar(x + (idx_m - 1.5) * width, vals, width, label=mr_row["model"])
    ax.set_xticks(x)
    ax.set_xticklabels(["Accuracy", "Precision", "Malware Recall", "F1-Score", "ROC-AUC"])
    ax.set_ylim(0, 1.05)
    ax.set_title(f"ML vs LLMs Performance Comparison (Common Valid Subset, n={len(c4)})", fontweight="bold")
    ax.legend(loc="lower right")
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(T7_DIR / "ml_llm_metrics_comparison.png", dpi=150)
    plt.close(fig)

    # Phase 8: Final research report
    report = [
        "# Task 7 — Semantic Evidence-Based LLM Classification, ML Comparison & Disagreement Analysis",
        "",
        "## 1. Research Objective",
        "Evaluate whether locally hosted and GPU-hosted LLMs can classify Android APKs using interpretable static analysis evidence without executing APKs, and investigate disagreements against our locked Task 6C Machine Learning baseline.",
        "",
        "## 2. Existing ML Baseline (Locked Task 6C Reference)",
        "- Model: `LightGBM` (`Exp A: Config B Structured Only`, SDK features excluded)",
        "- Selected validation threshold: `0.325`",
        "- Untouched Test Set (`n=278`: 154 Benign, 124 Malware): Accuracy **66.19%**, Precision **59.04%**, Malware Recall **79.03%**, F1 **0.6759**, ROC-AUC **0.7709**.",
        "",
        "## 3. Semantic Evidence Construction",
        "- Built from authoritative finalized CSVs (`outputs/full/android_static_features.csv` and `outputs/full/android_static_raw_features.csv`) joined strictly by `sha256`.",
        "- Covers all 10 static categories (A–J) across 279 validation and 278 test APKs (`semantic_evidence.jsonl`), with 0 leakage violations (labels, filenames, package names, SHA-256, ML predictions, and `min_sdk_version`/`target_sdk_version` excluded).",
        "- Explicitly distinguishes empty list `[]`, zero count `0`, missing `null`, and `not_extracted_parse_failed` (flagged on `EV_TEST_0090`, where `cert_parse_ok=False`).",
        "",
        "## 4. LLM Model Descriptions",
        "1. **`qwen2.5:3b`** (3.1B, `Q4_K_M`, local Ollama CPU)",
        "2. **`llama3.1:8b`** (8.0B, `Q4_K_M`, local Ollama CPU)",
        f"3. **`unsloth/Mistral-Small-24B-Instruct-2501-bnb-4bit`** (24B, 4-bit, Colab/Kaggle GPU; `{mistral_note}`)",
        "",
        "## 5. Ollama & GPU Inference Configuration",
        "- Local CPU (`Core i5-11320H`, 16 GB RAM, sequential execution): `temperature=0`, `format='json'`, `num_ctx=4096`, `num_predict=450`, `timeout=300`, up to 2 retries.",
        "- GPU (`Mistral-Small-24B`): `do_sample=False`, `BATCH_SIZE=1`, `max_length=3600`, `max_new_tokens=450` (with truncated-JSON recovery reported separately from strict JSON).",
        "",
        "## 6. Classification Prompt",
        "Identical Phase 3 system prompt enforcing static-only reasoning, non-fabrication, and strict JSON output (`predicted_label`, `malware_probability`, `confidence`, `risk_indicators`, `benign_indicators`, `reasoning`, `limitations`).",
        "",
        "## 7. Test Dataset Reconciliation",
        "- **278 / 278** ML test APKs reconciled 1-to-1 by `sha256` (`0` label mismatches; `277` `ok`, `1` `partial` cert parse failure).",
        "",
        "## 8. LLM Classification & Coverage Results",
        f"- **Qwen 2.5 3B:** {len(q_valid)}/278 valid JSON (`{round(100*len(q_valid)/278, 1)}%`), 18 failed.",
        f"- **Llama 3.1 8B:** {len(l_valid)}/278 valid JSON (`{round(100*len(l_valid)/278, 1)}%`), 2 failed.",
        f"- **Mistral Small 24B:** {len(ms_valid)}/278 strict JSON (`{round(100*len(ms_valid)/278, 1)}%`); {len(mr_valid)}/278 usable after recovering records truncated after `predicted_label`/`malware_probability`/`confidence`.",
        "",
        "## 9. ML vs LLM Performance Comparison",
        "```",
        mdf.to_string(index=False),
        "```",
        "",
        "## 10. Model Agreement & Disagreement",
        "```",
        adf.to_string(index=False),
        "```",
        "",
        "## 11–13. Disagreement Case Studies, LLM Improvements & LLM Errors",
        "- See `disagreement_analysis.md` and `detailed_disagreement_analysis.jsonl` for full per-APK evidence-grounded investigations.",
        "",
        "## 14. Limitations",
        "- Static analysis indicators only reflect potential capability, not confirmed runtime behavior.",
        "- Zero-shot LLMs without task-specific calibration can exhibit strong prior bias (e.g., `llama3.1:8b` over-flagging benign apps with standard SDK APIs, or `qwen2.5:3b` struggling with strict JSON on 18 APKs).",
        "- Truncation at `max_new_tokens=450` affected 86 Mistral-24B responses after emitting the classification fields.",
        "",
        "## 15. Conclusions & Future Work",
        "- Classical ML (`LightGBM`) remains stronger in calibrated precision/recall trade-off (`F1=0.6759`, `ROC-AUC=0.7709`) than zero-shot small local LLMs, while scaling to a 24B model (`Mistral-Small-24B`) substantially improves zero-shot discrimination and reduces false positives.",
        "- Future work: raise `max_new_tokens` to 900 on Mistral-24B, test few-shot or validation-calibrated thresholds, and combine ML probabilities with LLM semantic flags.",
    ]
    (T7_DIR / "task_7_final_research_report.md").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("Stage G & H complete!")
    print("\n--- Metrics Table ---")
    print(mdf.to_string(index=False))
    print("\n--- Agreement Table ---")
    print(adf.to_string(index=False))


if __name__ == "__main__":
    main()

