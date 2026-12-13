"""Stage 3: Targeted recovery of timed-out APKs into outputs/full/checkpoints/recovered.jsonl."""

from __future__ import annotations

import csv
import json
import multiprocessing as mp
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.aggregator import _worker_file_entry, read_worker_result
from src.config import OUTPUTS_DIR, PROJECT_ROOT
from src.extractors.metadata import extract_metadata

MB = 1024 * 1024


def load_timed_out_inventory_records(
    inventory_csv: Path,
    status_jsonl: Path,
) -> list[dict[str, Any]]:
    """Return unique inventory records whose latest status in status.jsonl is 'timeout'."""
    latest_status: dict[str, str] = {}
    with open(status_jsonl, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                latest_status[rec["sample_id"]] = rec["status"]

    timeout_ids = {sid for sid, st in latest_status.items() if st == "timeout"}

    with open(inventory_csv, newline="", encoding="utf-8") as f:
        inv_rows = list(csv.DictReader(f))

    targets: list[dict[str, Any]] = []
    for r in inv_rows:
        if r["sample_id"] in timeout_ids:
            r["apk_size_bytes"] = int(r["apk_size_bytes"])
            r["label"] = int(r["label"])
            targets.append(r)

    # Verify uniqueness of sample_id and sha256
    sids = [r["sample_id"] for r in targets]
    shas = [r["sha256"] for r in targets]
    assert len(targets) == len(timeout_ids), f"Mismatch: {len(targets)} != {len(timeout_ids)}"
    assert len(set(sids)) == len(targets), "Duplicate sample_ids in timeout targets"
    assert len(set(shas)) == len(targets), "Duplicate sha256s in timeout targets"
    return targets


def _recover_tier(
    records: list[dict[str, Any]],
    max_workers: int,
    timeout_sec: int,
    already_done: set[str],
    out_jsonl: Path,
) -> None:
    pending = [r for r in records if r["sample_id"] not in already_done]
    if not pending:
        return

    ctx = mp.get_context("spawn")
    active: list[dict[str, Any]] = []
    idx = 0

    with (
        tempfile.TemporaryDirectory(prefix="recover_ipc_") as tmp_dir,
        open(out_jsonl, "a", encoding="utf-8") as out_f,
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
                rec = item["rec"]
                res_path: Path = item["res_path"]

                if proc.is_alive():
                    if elapsed >= timeout_sec:
                        proc.terminate()
                        proc.join(timeout=3)
                        if proc.is_alive():
                            proc.kill()
                            proc.join(timeout=2)
                        res_path.unlink(missing_ok=True)
                        res_path.with_suffix(".tmp").unlink(missing_ok=True)
                        meta, _, _, _ = extract_metadata(item["apk_path"], inventory_record=rec)
                        m_row = {
                            **meta,
                            "extraction_status": "timeout",
                            "manifest_parse_ok": False,
                            "dex_parse_ok": False,
                            "cert_parse_ok": False,
                            "media_parse_ok": False,
                            "native_parse_ok": False,
                            "total_extract_s": round(elapsed, 4),
                        }
                        r_row = {"sample_id": rec["sample_id"], "sha256": rec["sha256"], "label": rec["label"]}
                        errs = [{"sample_id": rec["sample_id"], "module": "worker", "error": f"TimeoutAfter({timeout_sec}s)"}]
                        rec_status = "timeout"
                        rec_err = f"TimeoutAfter({timeout_sec}s)"
                    else:
                        still_active.append(item)
                        continue
                else:
                    proc.join(timeout=1)
                    tag, payload = read_worker_result(res_path, proc.exitcode)
                    res_path.unlink(missing_ok=True)
                    res_path.with_suffix(".tmp").unlink(missing_ok=True)
                    if tag == "ok":
                        m_row, r_row, errs = payload
                        rec_status = m_row.get("extraction_status", "ok")
                        rec_err = "; ".join(f"{e['module']}:{e['error']}" for e in errs) if errs else ""
                    else:
                        meta, _, _, _ = extract_metadata(item["apk_path"], inventory_record=rec)
                        m_row = {
                            **meta,
                            "extraction_status": "failed",
                            "manifest_parse_ok": False,
                            "dex_parse_ok": False,
                            "cert_parse_ok": False,
                            "media_parse_ok": False,
                            "native_parse_ok": False,
                            "total_extract_s": round(elapsed, 4),
                        }
                        r_row = {"sample_id": rec["sample_id"], "sha256": rec["sha256"], "label": rec["label"]}
                        errs = [{"sample_id": rec["sample_id"], "module": "worker", "error": str(payload)}]
                        rec_status = "failed"
                        rec_err = str(payload)

                bundle = {
                    "sample_id": rec["sample_id"],
                    "sha256": rec["sha256"],
                    "label": rec["label"],
                    "recovered_after_ipc_fix": True,
                    "recovery_timestamp": datetime.now(timezone.utc).isoformat(),
                    "recovery_status": rec_status,
                    "original_extraction_status": "timeout",
                    "recovery_error": rec_err,
                    "master": m_row,
                    "raw": r_row,
                    "errors": errs,
                }
                out_f.write(json.dumps(bundle, allow_nan=True) + "\n")
                out_f.flush()
            active = still_active
            if active:
                time.sleep(0.1)


def run_recovery() -> dict[str, Any]:
    ckpt_dir = OUTPUTS_DIR / "full" / "checkpoints"
    inv_csv = OUTPUTS_DIR / "inventory.csv"
    status_jsonl = ckpt_dir / "status.jsonl"
    recovered_jsonl = ckpt_dir / "recovered.jsonl"

    targets = load_timed_out_inventory_records(inv_csv, status_jsonl)
    already_done: set[str] = set()
    if recovered_jsonl.exists():
        with open(recovered_jsonl, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    already_done.add(json.loads(line)["sample_id"])

    t0 = time.perf_counter()
    small = [r for r in targets if r["apk_size_bytes"] <= 50 * MB]
    med = [r for r in targets if 50 * MB < r["apk_size_bytes"] <= 150 * MB]
    large = [r for r in targets if r["apk_size_bytes"] > 150 * MB]

    _recover_tier(small, 4, 120, already_done, recovered_jsonl)
    _recover_tier(med, 2, 180, already_done, recovered_jsonl)
    _recover_tier(large, 1, 300, already_done, recovered_jsonl)
    wall_s = round(time.perf_counter() - t0, 2)

    rec_rows = [json.loads(l) for l in recovered_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
    status_counts = Counter(r["recovery_status"] for r in rec_rows)
    by_label = Counter((r["label"], r["recovery_status"]) for r in rec_rows)
    print(f"Targets={len(targets)}, RecoveredRows={len(rec_rows)}, Wall={wall_s}s")
    print(f"StatusCounts={dict(status_counts)}")
    print(f"ByLabel={dict(by_label)}")
    return {"targets": len(targets), "recovered_rows": len(rec_rows), "status_counts": dict(status_counts), "wall_s": wall_s}


if __name__ == "__main__":
    run_recovery()

