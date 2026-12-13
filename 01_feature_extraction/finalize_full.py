"""Task 4F Finalization: Assemble canonical 1,869-APK outputs from checkpoints + recovered.jsonl."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pandas as pd

from src.config import OUTPUTS_DIR
from src.validator import validate_outputs


def finalize_full_outputs() -> dict[str, Any]:
    full_dir = OUTPUTS_DIR / "full"
    ckpt_dir = full_dir / "checkpoints"

    # 1. Load inventory (authoritative list of 1,869 unique APKs)
    with open(OUTPUTS_DIR / "inventory.csv", newline="", encoding="utf-8") as f:
        inv_rows = list(csv.DictReader(f))
    inv_by_id = {r["sample_id"]: r for r in inv_rows}
    assert len(inv_rows) == 1869 and len(inv_by_id) == 1869

    # 2. Load original checkpoints (preserving first non-timeout or latest non-timeout; never overwrite ok)
    orig_master: dict[str, dict[str, Any]] = {}
    master_cols: list[str] = []
    with open(ckpt_dir / "master.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            for k in r:
                if k not in master_cols:
                    master_cols.append(k)
            sid = r["sample_id"]
            if sid not in orig_master:
                orig_master[sid] = r
            elif orig_master[sid].get("extraction_status") == "timeout" and r.get("extraction_status") not in ("timeout", "failed"):
                orig_master[sid] = r

    orig_raw: dict[str, dict[str, Any]] = {}
    raw_cols: list[str] = []
    with open(ckpt_dir / "raw.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            for k in r:
                if k not in raw_cols:
                    raw_cols.append(k)
            sid = r["sample_id"]
            if sid not in orig_raw:
                orig_raw[sid] = r

    orig_status_hist: dict[str, list[dict[str, Any]]] = defaultdict(list)
    with open(ckpt_dir / "status.jsonl", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                orig_status_hist[r["sample_id"]].append(r)

    orig_errors: list[dict[str, Any]] = []
    with open(ckpt_dir / "errors.jsonl", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                orig_errors.append(json.loads(line))

    # 3. Load recovered.jsonl (84 APKs)
    rec_by_id: dict[str, dict[str, Any]] = {}
    with open(ckpt_dir / "recovered.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            b = json.loads(line)
            sid = b["sample_id"]
            assert sid not in rec_by_id, f"Duplicate sample_id in recovered.jsonl: {sid}"
            rec_by_id[sid] = b
            for k in b["master"]:
                if k not in master_cols:
                    master_cols.append(k)
            for k in b["raw"]:
                if k not in raw_cols:
                    raw_cols.append(k)

    # 4. Build canonical records with strict conflict checks
    canonical_master: list[dict[str, Any]] = []
    canonical_raw: list[dict[str, Any]] = []
    canonical_status: list[dict[str, Any]] = []
    canonical_errors: list[dict[str, Any]] = []

    orig_errs_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in orig_errors:
        orig_errs_by_id[e["sample_id"]].append(e)

    for inv in inv_rows:
        sid = inv["sample_id"]
        inv_sha = inv["sha256"]
        inv_lbl = int(inv["label"])

        om = orig_master[sid]
        hist = orig_status_hist[sid]
        orig_st = om.get("extraction_status", "failed")
        retried_in_task232 = any(h.get("is_retry") for h in hist)

        if orig_st == "timeout":
            assert sid in rec_by_id, f"Timeout record {sid} missing from recovered.jsonl"
            rec = rec_by_id[sid]
            m_row = rec["master"]
            r_row = rec["raw"]
            errs = rec["errors"]
            rec_flag = True
            rec_ts = rec["recovery_timestamp"]
            rec_st = rec["recovery_status"]
        else:
            # Rule 1 & 4: Never overwrite original ok/partial/failed
            m_row = om
            r_row = orig_raw[sid]
            errs = orig_errs_by_id[sid]
            rec_flag = False
            rec_ts = ""
            rec_st = ""

        # Conflict checks (Rule 6 & 7)
        assert m_row["sample_id"] == sid, f"sample_id mismatch for {sid}"
        assert m_row["sha256"] == inv_sha, f"sha256 mismatch for {sid}"
        assert int(m_row["label"]) == inv_lbl, f"label mismatch for {sid}"
        assert r_row["sample_id"] == sid and r_row["sha256"] == inv_sha and int(r_row["label"]) == inv_lbl

        canonical_master.append(m_row)
        canonical_raw.append(r_row)
        canonical_errors.extend(errs)
        canonical_status.append({
            "sample_id": sid,
            "sha256": inv_sha,
            "label": inv_lbl,
            "apk_size_bytes": int(inv["apk_size_bytes"]),
            "android_version": inv["android_version"],
            "original_extraction_status": orig_st,
            "retried_in_task232": retried_in_task232,
            "recovered_after_ipc_fix": rec_flag,
            "recovery_status": rec_st,
            "recovery_timestamp": rec_ts,
            "final_status": m_row.get("extraction_status", "failed"),
            "manifest_parse_ok": m_row.get("manifest_parse_ok", False),
            "dex_parse_ok": m_row.get("dex_parse_ok", False),
            "cert_parse_ok": m_row.get("cert_parse_ok", False),
            "media_parse_ok": m_row.get("media_parse_ok", False),
            "native_parse_ok": m_row.get("native_parse_ok", False),
        })

    # 5. Write final CSVs
    master_csv = full_dir / "android_static_features.csv"
    raw_csv = full_dir / "android_static_raw_features.csv"
    err_csv = full_dir / "extraction_errors.csv"
    status_csv = full_dir / "extraction_status.csv"
    val_csv = full_dir / "validation_report.csv"

    with open(master_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=master_cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(canonical_master)

    with open(raw_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=raw_cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(canonical_raw)

    with open(status_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(canonical_status[0].keys()))
        w.writeheader()
        w.writerows(canonical_status)

    with open(err_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sample_id", "module", "error"])
        w.writeheader()
        w.writerows(canonical_errors)

    # 6. Run validator.py
    val_ok, val_checks = validate_outputs(OUTPUTS_DIR / "inventory.csv", master_csv, raw_csv, val_csv)

    # 7. Write extraction_summary.txt
    final_counts = Counter(r["final_status"] for r in canonical_status)
    by_label = Counter((r["label"], r["final_status"]) for r in canonical_status)
    mod_ok = {
        m: sum(1 for r in canonical_status if r[m] is True)
        for m in ["manifest_parse_ok", "dex_parse_ok", "cert_parse_ok", "media_parse_ok", "native_parse_ok"]
    }
    summary_lines = [
        "Task 4F: Final Canonical Static Feature Dataset Summary",
        "=" * 56,
        f"Total unique APKs:       {len(canonical_master)}",
        f"Benign / Malware:        {sum(1 for r in canonical_status if r['label']==0)} / {sum(1 for r in canonical_status if r['label']==1)}",
        f"Final status counts:     {dict(final_counts)}",
        f"By label & status:       {dict(by_label)}",
        f"Recovered records used:  {sum(1 for r in canonical_status if r['recovered_after_ipc_fix'])}",
        f"Module success counts:   {mod_ok}",
        f"Canonical error rows:    {len(canonical_errors)}",
        f"Validator passed:        {val_ok}",
        f"Master CSV shape:        {pd.read_csv(master_csv).shape}",
        f"Raw CSV shape:           {pd.read_csv(raw_csv).shape}",
    ]
    (full_dir / "extraction_summary.txt").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    print("\n".join(summary_lines))
    return {"val_ok": val_ok, "final_counts": dict(final_counts), "mod_ok": mod_ok}


if __name__ == "__main__":
    finalize_full_outputs()

