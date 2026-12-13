#!/usr/bin/env python3
"""
Task 7 — Stage F: Full Sequential LLM Inference on Exact 278 ML Test APKs

Runs qwen2.5:3b sequentially on all 278 EV_TEST_* records, then llama3.1:8b
sequentially on the same 278 EV_TEST_* records.
Supports safe resume from existing JSONL outputs.
Never exposes ground-truth labels, SHA-256, filenames, or ML predictions to LLMs.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd

BASE_DIR = Path("/media/pranav/HP P900/apks/task_7_llm_classification")
sys.path.insert(0, str(BASE_DIR))

from run_llm_pilot import query_ollama  # noqa: E402


def load_completed_ids(jsonl_path: Path) -> set[str]:
    done: set[str] = set()
    if not jsonl_path.exists():
        return done
    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if "evidence_id" in obj:
                    done.add(obj["evidence_id"])
            except Exception:
                continue
    return done


def main() -> None:
    mapping = pd.read_csv(BASE_DIR / "semantic_evidence_id_mapping.csv")
    test_map = mapping[mapping["dataset_split"] == "test"].copy()
    assert len(test_map) == 278, f"Expected 278 test APKs, got {len(test_map)}"

    test_ids = set(test_map["evidence_id"])
    ev_by_id: dict[str, dict[str, Any]] = {}
    with open(BASE_DIR / "semantic_evidence.jsonl", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            if obj["evidence_id"] in test_ids:
                ev_by_id[obj["evidence_id"]] = obj

    assert len(ev_by_id) == 278, f"Expected 278 test evidence records, got {len(ev_by_id)}"

    errors_csv = BASE_DIR / "llm_inference_errors.csv"
    perf_csv = BASE_DIR / "inference_performance.csv"

    error_rows: list[dict[str, Any]] = []
    if errors_csv.exists():
        try:
            error_rows = pd.read_csv(errors_csv).to_dict(orient="records")
        except Exception:
            error_rows = []

    perf_rows: list[dict[str, Any]] = []

    for model_tag, short in [("qwen2.5:3b", "qwen"), ("llama3.1:8b", "llama")]:
        preds_path = BASE_DIR / f"{short}_predictions.jsonl"
        raw_path = BASE_DIR / f"{short}_raw_responses.jsonl"

        done_ids = load_completed_ids(preds_path)
        print(
            f"\n=== Stage F: {model_tag} | Total=278 | Already done={len(done_ids)} | Remaining={278 - len(done_ids)} ===",
            flush=True,
        )

        model_times: list[float] = []
        model_retries = 0
        model_failures = 0
        model_success = 0

        with (
            open(preds_path, "a", encoding="utf-8") as f_pred,
            open(raw_path, "a", encoding="utf-8") as f_raw,
        ):
            for idx, row in enumerate(test_map.itertuples(index=False), start=1):
                eid = row.evidence_id
                if eid in done_ids:
                    continue

                res = query_ollama(model_tag, ev_by_id[eid], max_retries=2)
                model_times.append(res["elapsed_s"])
                model_retries += res["retries"]

                f_raw.write(
                    json.dumps(
                        {
                            "evidence_id": eid,
                            "sample_id": row.sample_id,
                            "sha256": row.sha256,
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
                            "sample_id": row.sample_id,
                            "sha256": row.sha256,
                            "model": model_tag,
                            "final_ok": res["ok"],
                            "retries": res["retries"],
                            "elapsed_s": res["elapsed_s"],
                            "errors": " | ".join(res["errors"]),
                        }
                    )
                    pd.DataFrame(error_rows).to_csv(errors_csv, index=False)

                if res["ok"] and res["parsed"] is not None:
                    model_success += 1
                    p = res["parsed"]
                    pred_int = 1 if p["predicted_label"] == "MALICIOUS" else 0
                    pred_record = {
                        "evidence_id": eid,
                        "sample_id": row.sample_id,
                        "sha256": row.sha256,
                        "actual_label": int(row.actual_label),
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
                else:
                    model_failures += 1
                    pred_record = {
                        "evidence_id": eid,
                        "sample_id": row.sample_id,
                        "sha256": row.sha256,
                        "actual_label": int(row.actual_label),
                        "model": model_tag,
                        "predicted_label": "FAILED",
                        "predicted_binary": None,
                        "malware_probability": None,
                        "confidence": None,
                        "risk_indicators": [],
                        "benign_indicators": [],
                        "reasoning": "",
                        "limitations": res["errors"],
                        "elapsed_s": res["elapsed_s"],
                        "retries": res["retries"],
                    }

                f_pred.write(json.dumps(pred_record, ensure_ascii=False) + "\n")
                f_pred.flush()

                if idx % 10 == 0 or not res["ok"]:
                    avg_t = sum(model_times) / len(model_times) if model_times else 0.0
                    print(
                        f"  [{model_tag}] {idx}/278 ({eid}): "
                        f"pred={pred_record['predicted_label']} prob={pred_record['malware_probability']} "
                        f"t={res['elapsed_s']}s (avg={avg_t:.1f}s)",
                        flush=True,
                    )

        # Compute full model performance summary from saved predictions
        all_recs = []
        with open(preds_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    all_recs.append(json.loads(line))
        ok_recs = [r for r in all_recs if r["predicted_label"] in {"BENIGN", "MALICIOUS"}]
        all_times = [r["elapsed_s"] for r in all_recs if r.get("elapsed_s") is not None]
        perf_rows.append(
            {
                "model": model_tag,
                "total_test_apks": 278,
                "valid_predictions": len(ok_recs),
                "failed_predictions": len(all_recs) - len(ok_recs),
                "total_retries": sum(r.get("retries", 0) for r in all_recs),
                "total_time_s": round(sum(all_times), 2),
                "avg_time_s": round(sum(all_times) / len(all_times), 2) if all_times else 0.0,
                "min_time_s": round(min(all_times), 2) if all_times else 0.0,
                "max_time_s": round(max(all_times), 2) if all_times else 0.0,
            }
        )
        pd.DataFrame(perf_rows).to_csv(perf_csv, index=False)

    if not errors_csv.exists():
        pd.DataFrame(
            columns=[
                "evidence_id",
                "sample_id",
                "sha256",
                "model",
                "final_ok",
                "retries",
                "elapsed_s",
                "errors",
            ]
        ).to_csv(errors_csv, index=False)

    print("\nStage F complete. Performance summary:", flush=True)
    print(pd.DataFrame(perf_rows).to_string(index=False), flush=True)


if __name__ == "__main__":
    main()

