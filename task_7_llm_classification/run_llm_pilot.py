#!/usr/bin/env python3
"""
Task 7 — Stage D: Validation-Only Pilot

Runs sequential inference on 10 stratified validation APKs (5 Benign, 5 Malware)
using qwen2.5:3b first, then llama3.1:8b, via the local Ollama HTTP API.
Never touches the 278 test APKs.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pandas as pd
import requests
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score

BASE_DIR = Path("/media/pranav/HP P900/apks/task_7_llm_classification")
OLLAMA_URL = "http://localhost:11434/api/chat"

SYSTEM_PROMPT = """You are an expert Android static malware analyst.

Your task is to classify an Android application using only the static analysis evidence supplied to you.

The APK has NOT been executed.

You must not assume that a referenced API, permission, component or network indicator was actually used at runtime.

### Classification

Determine whether the application is:

- BENIGN
- MALICIOUS

### Analysis rules

1. Examine permissions and identify potentially sensitive capabilities.
2. Examine manifest components and intent filters.
3. Examine sensitive API references.
4. Examine network indicators.
5. Examine manifest security settings and DEX structure.
6. Consider combinations of evidence.
7. Do not classify an application as malicious based only on dangerous permissions.
8. Do not assume missing indicators prove an application is benign.
9. Do not invent behaviour or evidence.
10. If the evidence is weak or ambiguous, reflect that in your confidence.
11. Explain the classification using only supplied evidence.

### Required JSON output

{
  "predicted_label": "BENIGN or MALICIOUS",
  "malware_probability": 0.0,
  "confidence": "LOW, MEDIUM or HIGH",
  "risk_indicators": [],
  "benign_indicators": [],
  "reasoning": "",
  "limitations": []
}

The malware_probability must be between 0 and 1.

A value closer to 1 means greater suspicion of malware.

Return valid JSON only.

Do not include Markdown or additional commentary."""

REQUIRED_KEYS = {
    "predicted_label",
    "malware_probability",
    "confidence",
    "risk_indicators",
    "benign_indicators",
    "reasoning",
    "limitations",
}


def validate_llm_json(raw_text: str) -> tuple[bool, dict[str, Any] | None, str]:
    try:
        obj = json.loads(raw_text)
    except Exception as exc:
        return False, None, f"json_decode_error: {exc}"

    if not isinstance(obj, dict):
        return False, None, "root_not_dict"

    missing = REQUIRED_KEYS - set(obj.keys())
    if missing:
        return False, None, f"missing_keys: {sorted(missing)}"

    lbl = str(obj["predicted_label"]).strip().upper()
    if lbl not in {"BENIGN", "MALICIOUS"}:
        return False, None, f"invalid_predicted_label: {obj['predicted_label']}"

    try:
        prob = float(obj["malware_probability"])
    except Exception:
        return False, None, f"invalid_probability: {obj['malware_probability']}"

    if not (0.0 <= prob <= 1.0):
        return False, None, f"probability_out_of_range: {prob}"

    conf = str(obj["confidence"]).strip().upper()
    if conf not in {"LOW", "MEDIUM", "HIGH"}:
        return False, None, f"invalid_confidence: {obj['confidence']}"

    obj["predicted_label"] = lbl
    obj["malware_probability"] = prob
    obj["confidence"] = conf
    return True, obj, ""


def query_ollama(model: str, evidence_payload: dict[str, Any], max_retries: int = 2) -> dict[str, Any]:
    user_msg = (
        "Classify the following Android APK using only the supplied static analysis evidence. "
        "Return valid JSON only.\n\n"
        + json.dumps(evidence_payload, ensure_ascii=False, separators=(",", ":"))
    )
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0,
            "num_ctx": 4096,
            "num_predict": 450,
        },
    }

    attempts = 0
    errors: list[str] = []
    t_start = time.perf_counter()
    raw_content = ""

    while attempts <= max_retries:
        attempts += 1
        try:
            resp = requests.post(OLLAMA_URL, json=payload, timeout=300)
            resp.raise_for_status()
            data = resp.json()
            raw_content = data.get("message", {}).get("content", "")
            ok, parsed, err_msg = validate_llm_json(raw_content)
            if ok and parsed is not None:
                elapsed = round(time.perf_counter() - t_start, 2)
                return {
                    "ok": True,
                    "parsed": parsed,
                    "raw_content": raw_content,
                    "attempts": attempts,
                    "retries": attempts - 1,
                    "elapsed_s": elapsed,
                    "errors": errors,
                }
            errors.append(f"attempt_{attempts}: {err_msg}")
        except Exception as exc:
            errors.append(f"attempt_{attempts}: request_error: {exc}")

    elapsed = round(time.perf_counter() - t_start, 2)
    return {
        "ok": False,
        "parsed": None,
        "raw_content": raw_content,
        "attempts": attempts,
        "retries": attempts - 1,
        "elapsed_s": elapsed,
        "errors": errors,
    }


def main() -> None:
    mapping = pd.read_csv(BASE_DIR / "semantic_evidence_id_mapping.csv")
    val_map = mapping[mapping["dataset_split"] == "validation"].copy()

    # Stratified sample of 5 benign (0) + 5 malware (1)
    benign_5 = val_map[val_map["actual_label"] == 0].head(5)
    malware_5 = val_map[val_map["actual_label"] == 1].head(5)
    pilot_df = pd.concat([benign_5, malware_5], ignore_index=True)
    pilot_ids = list(pilot_df["evidence_id"])
    pilot_set = set(pilot_ids)

    ev_by_id: dict[str, dict[str, Any]] = {}
    with open(BASE_DIR / "semantic_evidence.jsonl", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            if obj["evidence_id"] in pilot_set:
                ev_by_id[obj["evidence_id"]] = obj

    assert len(ev_by_id) == 10
    assert all(eid.startswith("EV_VAL_") for eid in ev_by_id)

    error_rows: list[dict[str, Any]] = []
    summary_stats: dict[str, Any] = {"pilot_n": len(pilot_ids), "models": {}}

    for model_tag, short in [("qwen2.5:3b", "qwen"), ("llama3.1:8b", "llama")]:
        print(f"\n=== Running validation pilot for {model_tag} (10 APKs) ===", flush=True)
        preds_path = BASE_DIR / f"pilot_{short}_predictions.jsonl"
        raw_path = BASE_DIR / f"pilot_{short}_raw_responses.jsonl"

        y_true: list[int] = []
        y_pred: list[int] = []
        y_prob: list[float] = []
        times: list[float] = []
        valid_count = 0
        total_retries = 0

        with (
            open(preds_path, "w", encoding="utf-8") as f_pred,
            open(raw_path, "w", encoding="utf-8") as f_raw,
        ):
            for _, row in pilot_df.iterrows():
                eid = row["evidence_id"]
                actual = int(row["actual_label"])
                res = query_ollama(model_tag, ev_by_id[eid])
                times.append(res["elapsed_s"])
                total_retries += res["retries"]

                f_raw.write(
                    json.dumps(
                        {
                            "evidence_id": eid,
                            "model": model_tag,
                            "ok": res["ok"],
                            "attempts": res["attempts"],
                            "elapsed_s": res["elapsed_s"],
                            "errors": res["errors"],
                            "raw_content": res["raw_content"],
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                f_raw.flush()

                if res["errors"]:
                    error_rows.append(
                        {
                            "evidence_id": eid,
                            "model": model_tag,
                            "final_ok": res["ok"],
                            "retries": res["retries"],
                            "errors": " | ".join(res["errors"]),
                        }
                    )

                if res["ok"] and res["parsed"] is not None:
                    valid_count += 1
                    p = res["parsed"]
                    pred_int = 1 if p["predicted_label"] == "MALICIOUS" else 0
                    y_true.append(actual)
                    y_pred.append(pred_int)
                    y_prob.append(float(p["malware_probability"]))

                    pred_record = {
                        "evidence_id": eid,
                        "sha256": row["sha256"],
                        "actual_label": actual,
                        "model": model_tag,
                        "predicted_label": p["predicted_label"],
                        "predicted_binary": pred_int,
                        "malware_probability": p["malware_probability"],
                        "confidence": p["confidence"],
                        "risk_indicators": p["risk_indicators"],
                        "benign_indicators": p["benign_indicators"],
                        "reasoning": p["reasoning"],
                        "limitations": p["limitations"],
                        "elapsed_s": res["elapsed_s"],
                        "retries": res["retries"],
                    }
                    f_pred.write(json.dumps(pred_record, ensure_ascii=False) + "\n")
                    f_pred.flush()
                    print(
                        f"  {eid} (true={actual}): pred={p['predicted_label']} "
                        f"prob={p['malware_probability']:.2f} conf={p['confidence']} "
                        f"time={res['elapsed_s']}s retries={res['retries']}",
                        flush=True,
                    )
                else:
                    print(
                        f"  {eid} (true={actual}): FAILED after {res['attempts']} attempts "
                        f"errors={res['errors']}",
                        flush=True,
                    )

        avg_t = round(sum(times) / len(times), 2)
        metrics: dict[str, Any] = {
            "valid_json_count": valid_count,
            "failed_count": len(pilot_ids) - valid_count,
            "total_retries": total_retries,
            "avg_time_s": avg_t,
            "total_time_s": round(sum(times), 2),
        }
        if valid_count > 0 and len(set(y_true)) == 2:
            metrics.update(
                {
                    "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
                    "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
                    "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
                    "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
                    "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
                }
            )
        summary_stats["models"][model_tag] = metrics
        print(f"Summary for {model_tag}: {metrics}", flush=True)

    pd.DataFrame(error_rows).to_csv(BASE_DIR / "pilot_inference_errors.csv", index=False)
    with open(BASE_DIR / "pilot_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary_stats, f, indent=2)


if __name__ == "__main__":
    main()

