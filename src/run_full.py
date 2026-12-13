"""Task 4F: Checkpointed, adaptive-concurrency full static feature extraction for all 1,869 APKs."""

from __future__ import annotations

import csv
import json
import logging
import math
import multiprocessing as mp
import resource
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from src.aggregator import _worker_file_entry, read_worker_result
from src.config import LOGS_DIR, OUTPUTS_DIR, PROJECT_ROOT
from src.extractors.metadata import extract_metadata
from src.validator import validate_outputs

MB = 1024 * 1024


def _make_failed_record(
    apk_path: Path,
    inv_rec: dict[str, Any],
    status: str,
    elapsed_s: float,
    err_msg: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    meta, _, _, _ = extract_metadata(apk_path, inventory_record=inv_rec)
    sid = inv_rec["sample_id"]
    master_row = {
        **meta,
        "extraction_status": status,
        "manifest_parse_ok": False,
        "dex_parse_ok": False,
        "cert_parse_ok": False,
        "media_parse_ok": False,
        "native_parse_ok": False,
        "total_extract_s": round(elapsed_s, 4),
    }
    raw_row = {
        "sample_id": sid,
        "sha256": meta.get("sha256", ""),
        "label": meta.get("label", -1),
    }
    return master_row, raw_row, [{"sample_id": sid, "module": "worker", "error": err_msg}]


def _run_tier_concurrent(
    records: list[dict[str, Any]],
    tier_name: str,
    max_workers: int,
    timeout_sec: int,
    completed_ids: set[str],
    ckpt_master: Path,
    ckpt_raw: Path,
    ckpt_status: Path,
    ckpt_errors: Path,
) -> list[dict[str, Any]]:
    """Run a size-tier batch with bounded concurrent subprocesses and true timeout kill."""
    pending = [r for r in records if r["sample_id"] not in completed_ids]
    if not pending:
        return []

    ctx = mp.get_context("spawn")
    active: list[dict[str, Any]] = []
    idx = 0
    timed_out_recs: list[dict[str, Any]] = []

    with (
        tempfile.TemporaryDirectory(prefix="full_ipc_") as tmp_dir,
        open(ckpt_master, "a", encoding="utf-8") as fm,
        open(ckpt_raw, "a", encoding="utf-8") as fr,
        open(ckpt_status, "a", encoding="utf-8") as fs,
        open(ckpt_errors, "a", encoding="utf-8") as fe,
    ):
        tmp_root = Path(tmp_dir)
        while idx < len(pending) or active:
            while idx < len(pending) and len(active) < max_workers:
                rec = pending[idx]
                idx += 1
                apk_path = PROJECT_ROOT / rec["relative_apk_path"]
                res_path = tmp_root / f"{rec['sample_id']}_{uuid.uuid4().hex}.json"
                proc = ctx.Process(target=_worker_file_entry, args=(str(apk_path), rec, str(res_path)))
                proc.start()
                active.append({
                    "rec": rec,
                    "apk_path": apk_path,
                    "proc": proc,
                    "res_path": res_path,
                    "start": time.monotonic(),
                })

            still_active: list[dict[str, Any]] = []
            now = time.monotonic()
            for item in active:
                proc: mp.Process = item["proc"]
                elapsed = now - item["start"]
                if proc.is_alive():
                    if elapsed >= timeout_sec:
                        proc.terminate()
                        proc.join(timeout=3)
                        if proc.is_alive():
                            proc.kill()
                            proc.join(timeout=2)
                        rec = item["rec"]
                        m_row, r_row, errs = _make_failed_record(
                            item["apk_path"], rec, "timeout", elapsed, f"TimeoutAfter({timeout_sec}s)"
                        )
                        _write_checkpoint_row(fm, fr, fs, fe, rec, tier_name, m_row, r_row, errs, elapsed, is_retry=False)
                        timed_out_recs.append(rec)
                        item["res_path"].unlink(missing_ok=True)
                        item["res_path"].with_suffix(".tmp").unlink(missing_ok=True)
                        logging.warning("TIMEOUT %s (%s, %.1f MB) after %ds", rec["sample_id"], tier_name, rec["apk_size_bytes"] / MB, timeout_sec)
                    else:
                        still_active.append(item)
                else:
                    proc.join(timeout=1)
                    rec = item["rec"]
                    res_path: Path = item["res_path"]
                    tag, payload = read_worker_result(res_path, proc.exitcode)
                    res_path.unlink(missing_ok=True)
                    res_path.with_suffix(".tmp").unlink(missing_ok=True)
                    if tag == "ok":
                        m_row, r_row, errs = payload
                    else:
                        m_row, r_row, errs = _make_failed_record(
                            item["apk_path"], rec, "failed", elapsed, str(payload)
                        )
                    _write_checkpoint_row(fm, fr, fs, fe, rec, tier_name, m_row, r_row, errs, elapsed, is_retry=False)
            active = still_active
            if active:
                time.sleep(0.1)

    return timed_out_recs


def _write_checkpoint_row(
    fm: Any,
    fr: Any,
    fs: Any,
    fe: Any,
    rec: dict[str, Any],
    tier_name: str,
    m_row: dict[str, Any],
    r_row: dict[str, Any],
    errs: list[dict[str, Any]],
    elapsed: float,
    is_retry: bool,
) -> None:
    fm.write(json.dumps(m_row, allow_nan=True) + "\n")
    fm.flush()
    fr.write(json.dumps(r_row, allow_nan=True) + "\n")
    fr.flush()
    st_rec = {
        "sample_id": rec["sample_id"],
        "apk_size_bytes": rec["apk_size_bytes"],
        "tier": tier_name,
        "is_retry": is_retry,
        "status": m_row.get("extraction_status", "failed"),
        "elapsed_s": round(elapsed, 3),
        "manifest_parse_ok": m_row.get("manifest_parse_ok", False),
        "dex_parse_ok": m_row.get("dex_parse_ok", False),
        "cert_parse_ok": m_row.get("cert_parse_ok", False),
        "media_parse_ok": m_row.get("media_parse_ok", False),
        "native_parse_ok": m_row.get("native_parse_ok", False),
    }
    fs.write(json.dumps(st_rec) + "\n")
    fs.flush()
    for e in errs:
        fe.write(json.dumps(e) + "\n")
    fe.flush()


def run_full_extraction() -> dict[str, Any]:
    full_dir = OUTPUTS_DIR / "full"
    ckpt_dir = full_dir / "checkpoints"
    full_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        filename=str(LOGS_DIR / "full_extraction.log"),
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    with open(OUTPUTS_DIR / "inventory.csv", newline="", encoding="utf-8") as f:
        inv_rows = list(csv.DictReader(f))
    for r in inv_rows:
        r["apk_size_bytes"] = int(r["apk_size_bytes"])
        r["label"] = int(r["label"])

    ckpt_master = ckpt_dir / "master.jsonl"
    ckpt_raw = ckpt_dir / "raw.jsonl"
    ckpt_status = ckpt_dir / "status.jsonl"
    ckpt_errors = ckpt_dir / "errors.jsonl"

    completed_ids: set[str] = set()
    if ckpt_master.exists():
        with open(ckpt_master, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    completed_ids.add(json.loads(line)["sample_id"])

    t_start = time.perf_counter()

    tier_small = [r for r in inv_rows if r["apk_size_bytes"] <= 50 * MB]
    tier_med = [r for r in inv_rows if 50 * MB < r["apk_size_bytes"] <= 150 * MB]
    tier_large = [r for r in inv_rows if r["apk_size_bytes"] > 150 * MB]

    timeouts: list[dict[str, Any]] = []
    timeouts.extend(_run_tier_concurrent(tier_small, "small_<=50MB", 4, 120, completed_ids, ckpt_master, ckpt_raw, ckpt_status, ckpt_errors))
    timeouts.extend(_run_tier_concurrent(tier_med, "medium_50_150MB", 2, 180, completed_ids, ckpt_master, ckpt_raw, ckpt_status, ckpt_errors))
    timeouts.extend(_run_tier_concurrent(tier_large, "large_>150MB", 1, 300, completed_ids, ckpt_master, ckpt_raw, ckpt_status, ckpt_errors))

    # Single retry for timed-out APKs with workers=1 and timeout=420s
    retry_results: list[dict[str, Any]] = []
    if timeouts:
        ctx = mp.get_context("spawn")
        with (
            tempfile.TemporaryDirectory(prefix="retry_ipc_") as tmp_dir,
            open(ckpt_master, "a", encoding="utf-8") as fm,
            open(ckpt_raw, "a", encoding="utf-8") as fr,
            open(ckpt_status, "a", encoding="utf-8") as fs,
            open(ckpt_errors, "a", encoding="utf-8") as fe,
        ):
            tmp_root = Path(tmp_dir)
            for rec in timeouts:
                apk_path = PROJECT_ROOT / rec["relative_apk_path"]
                res_path = tmp_root / f"{rec['sample_id']}_{uuid.uuid4().hex}.json"
                proc = ctx.Process(target=_worker_file_entry, args=(str(apk_path), rec, str(res_path)))
                t0 = time.monotonic()
                proc.start()
                proc.join(timeout=420)
                elapsed = time.monotonic() - t0
                if proc.is_alive():
                    proc.terminate()
                    proc.join(timeout=3)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=2)
                    m_row, r_row, errs = _make_failed_record(apk_path, rec, "timeout", elapsed, "RetryTimeoutAfter(420s)")
                else:
                    tag, payload = read_worker_result(res_path, proc.exitcode)
                    if tag == "ok":
                        m_row, r_row, errs = payload
                    else:
                        m_row, r_row, errs = _make_failed_record(apk_path, rec, "failed", elapsed, str(payload))
                res_path.unlink(missing_ok=True)
                res_path.with_suffix(".tmp").unlink(missing_ok=True)
                _write_checkpoint_row(fm, fr, fs, fe, rec, "retry_1x", m_row, r_row, errs, elapsed, is_retry=True)
                retry_results.append({"sample_id": rec["sample_id"], "final_status": m_row.get("extraction_status")})

    total_wall_s = round(time.perf_counter() - t_start, 2)

    # Assemble final deduplicated CSVs in exact inventory order (retry overwrites initial timeout)
    master_by_id: dict[str, dict[str, Any]] = {}
    master_cols: list[str] = []
    with open(ckpt_master, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                row = json.loads(line)
                master_by_id[row["sample_id"]] = row
                for k in row:
                    if k not in master_cols:
                        master_cols.append(k)

    raw_by_id: dict[str, dict[str, Any]] = {}
    raw_cols: list[str] = []
    with open(ckpt_raw, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                row = json.loads(line)
                raw_by_id[row["sample_id"]] = row
                for k in row:
                    if k not in raw_cols:
                        raw_cols.append(k)

    ordered_master = [master_by_id[r["sample_id"]] for r in inv_rows]
    ordered_raw = [raw_by_id[r["sample_id"]] for r in inv_rows]

    master_csv = full_dir / "android_static_features.csv"
    raw_csv = full_dir / "android_static_raw_features.csv"
    with open(master_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=master_cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(ordered_master)

    with open(raw_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=raw_cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(ordered_raw)

    # Status CSV (preserving initial + retry history)
    status_rows: list[dict[str, Any]] = []
    with open(ckpt_status, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                status_rows.append(json.loads(line))
    status_csv = full_dir / "extraction_status.csv"
    with open(status_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(status_rows[0].keys()))
        w.writeheader()
        w.writerows(status_rows)

    err_rows: list[dict[str, Any]] = []
    if ckpt_errors.exists():
        with open(ckpt_errors, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    err_rows.append(json.loads(line))
    err_csv = full_dir / "extraction_errors.csv"
    with open(err_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sample_id", "module", "error"])
        w.writeheader()
        w.writerows(err_rows)

    val_csv = full_dir / "validation_report.csv"
    val_ok, val_checks = validate_outputs(OUTPUTS_DIR / "inventory.csv", master_csv, raw_csv, val_csv)

    final_counts = Counter(r.get("extraction_status", "failed") for r in ordered_master)
    max_rss_self_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2)
    max_rss_child_mb = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 2)

    summary_lines = [
        "Task 4F: Full Static Feature Extraction Summary",
        "=" * 50,
        f"Total inventory APKs:    {len(inv_rows)}",
        f"Total master rows:       {len(ordered_master)}",
        f"Final status counts:     {dict(final_counts)}",
        f"Initial timeouts:        {len(timeouts)}",
        f"Retry outcomes:          {Counter(r['final_status'] for r in retry_results)}",
        f"Wall-clock runtime (s):  {total_wall_s}",
        f"Throughput (APKs/min):   {round(len(inv_rows) / (total_wall_s / 60), 2) if total_wall_s > 0 else 0}",
        f"Peak RSS self/child MB:  {max_rss_self_mb} / {max_rss_child_mb}",
        f"Validator passed:        {val_ok}",
        f"Error log entries:       {len(err_rows)}",
    ]
    (full_dir / "extraction_summary.txt").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    print("\n".join(summary_lines))
    return {"final_counts": dict(final_counts), "val_ok": val_ok, "wall_s": total_wall_s}


if __name__ == "__main__":
    run_full_extraction()

