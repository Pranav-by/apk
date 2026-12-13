"""Task 4D: Feature aggregation pipeline with independent error isolation and true process timeouts."""

from __future__ import annotations

import csv
import json
import logging
import math
import multiprocessing as mp
import os
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

from loguru import logger as loguru_logger

from src.config import (
    DEFAULT_TIMEOUT_SEC,
    DEFAULT_WORKERS,
    LARGE_APK_THRESHOLD_BYTES,
    LOGS_DIR,
    OUTPUTS_DIR,
    PROJECT_ROOT,
)
from src.extractors.api_refs import extract_api_references
from src.extractors.certificate import extract_certificate_features
from src.extractors.dex_structure import extract_dex_structure
from src.extractors.manifest import extract_manifest_features
from src.extractors.media import extract_media_features
from src.extractors.metadata import extract_metadata
from src.extractors.native_embedded import extract_native_and_embedded
from src.extractors.network import extract_network_indicators

loguru_logger.disable("androguard")


def extract_single_apk(
    apk_path: Path,
    inventory_record: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Run all independent extractors on one APK without executing it."""
    from androguard.core.apk import APK

    errors: list[dict[str, Any]] = []
    timings: dict[str, float] = {}

    t0 = time.perf_counter()
    meta_feats, _, meta_ok, meta_err = extract_metadata(apk_path, inventory_record=inventory_record)
    timings["metadata_s"] = round(time.perf_counter() - t0, 4)
    sample_id = meta_feats.get("sample_id", "")
    if not meta_ok:
        errors.append({"sample_id": sample_id, "module": "metadata", "error": meta_err})

    # Open APK object (for manifest & certificate)
    apk_obj = None
    apk_open_err = ""
    t1 = time.perf_counter()
    try:
        apk_obj = APK(str(apk_path))
    except Exception as exc:
        apk_open_err = f"{type(exc).__name__}: {exc}"
    timings["apk_open_s"] = round(time.perf_counter() - t1, 4)

    # Manifest
    t2 = time.perf_counter()
    if apk_obj is not None:
        man_feats, man_raw, man_ok, man_err = extract_manifest_features(apk_obj)
    else:
        man_feats, man_raw, man_ok, man_err = extract_manifest_features(None)
        man_err = apk_open_err or man_err
    timings["manifest_s"] = round(time.perf_counter() - t2, 4)
    if not man_ok:
        errors.append({"sample_id": sample_id, "module": "manifest", "error": man_err})

    # Certificate
    t3 = time.perf_counter()
    if apk_obj is not None:
        cert_feats, cert_raw, cert_ok, cert_err = extract_certificate_features(apk_obj)
    else:
        cert_feats, cert_raw, cert_ok, cert_err = extract_certificate_features(None)
        cert_err = apk_open_err or cert_err
    timings["certificate_s"] = round(time.perf_counter() - t3, 4)
    if not cert_ok:
        errors.append({"sample_id": sample_id, "module": "certificate", "error": cert_err})

    # ZIP entry list shared by media & native_embedded
    zip_names: list[str] | None = None
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            zip_names = zf.namelist()
    except Exception:
        zip_names = None

    t4 = time.perf_counter()
    med_feats, _, med_ok, med_err = extract_media_features(apk_path, zip_names=zip_names)
    timings["media_s"] = round(time.perf_counter() - t4, 4)
    if not med_ok:
        errors.append({"sample_id": sample_id, "module": "media", "error": med_err})

    t5 = time.perf_counter()
    nat_feats, nat_raw, nat_ok, nat_err = extract_native_and_embedded(apk_path, zip_names=zip_names)
    timings["native_s"] = round(time.perf_counter() - t5, 4)
    if not nat_ok:
        errors.append({"sample_id": sample_id, "module": "native_embedded", "error": nat_err})

    # DEX structure + API refs + Network indicators
    t6 = time.perf_counter()
    dex_feats, dex_tables, dex_ok, dex_err = extract_dex_structure(
        apk_path,
        apk_size_bytes=meta_feats.get("apk_size_bytes"),
        extract_tables=True,
    )
    timings["dex_s"] = round(time.perf_counter() - t6, 4)
    if not dex_ok:
        errors.append({"sample_id": sample_id, "module": "dex_structure", "error": dex_err})

    t7 = time.perf_counter()
    api_feats, api_raw, api_ok, api_err = extract_api_references(dex_tables, dex_parse_ok=dex_ok)
    timings["api_refs_s"] = round(time.perf_counter() - t7, 4)
    if not api_ok and dex_ok:
        errors.append({"sample_id": sample_id, "module": "api_refs", "error": api_err})

    t8 = time.perf_counter()
    net_feats, net_raw, net_ok, net_err = extract_network_indicators(dex_tables, dex_parse_ok=dex_ok)
    timings["network_s"] = round(time.perf_counter() - t8, 4)
    if not net_ok and dex_ok:
        errors.append({"sample_id": sample_id, "module": "network", "error": net_err})

    all_ok = all([meta_ok, man_ok, cert_ok, med_ok, nat_ok, dex_ok, api_ok, net_ok])
    any_ok = any([man_ok, cert_ok, med_ok, nat_ok, dex_ok])
    status = "ok" if all_ok else ("partial" if any_ok else "failed")

    master_row: dict[str, Any] = {
        **meta_feats,
        "extraction_status": status,
        "manifest_parse_ok": man_ok,
        "dex_parse_ok": dex_ok,
        "cert_parse_ok": cert_ok,
        "media_parse_ok": med_ok,
        "native_parse_ok": nat_ok,
        **man_feats,
        **med_feats,
        **dex_feats,
        **api_feats,
        **net_feats,
        **nat_feats,
        **cert_feats,
        "total_extract_s": round(sum(timings.values()), 4),
    }

    raw_row: dict[str, Any] = {
        "sample_id": sample_id,
        "sha256": meta_feats.get("sha256", ""),
        "label": meta_feats.get("label", -1),
    }
    for d in (man_raw, api_raw, net_raw, nat_raw, cert_raw):
        for k, v in d.items():
            raw_row[k] = json.dumps(v) if isinstance(v, (list, dict)) else ("" if v is None else str(v))

    return master_row, raw_row, errors


def _worker_file_entry(apk_path_str: str, inv_rec: dict[str, Any] | None, result_path_str: str) -> None:
    """Execute single-APK extraction and atomically write JSON result to result_path."""
    res_path = Path(result_path_str)
    tmp_path = res_path.with_suffix(".tmp")
    try:
        m_row, r_row, errs = extract_single_apk(Path(apk_path_str), inv_rec)
        payload = {"status": "ok", "master": m_row, "raw": r_row, "errors": errs}
    except Exception as exc:
        payload = {"status": "err", "error": f"{type(exc).__name__}: {exc}"}

    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, allow_nan=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, res_path)


def read_worker_result(
    result_path: Path,
    exitcode: int | None,
) -> tuple[str, Any]:
    """Safely read and parse an atomic worker result file after process termination."""
    if not result_path.exists():
        return ("err", f"MissingResultFile(exitcode={exitcode})")
    try:
        data = json.loads(result_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "status" not in data:
            return ("err", "MalformedResultFile(missing_status)")
        if data["status"] == "ok":
            return ("ok", (data["master"], data["raw"], data["errors"]))
        return ("err", str(data.get("error", "UnknownWorkerError")))
    except Exception as exc:
        return ("err", f"CorruptResultFile({type(exc).__name__}: {exc})")


def run_single_with_timeout(
    apk_path: Path,
    inventory_record: dict[str, Any] | None = None,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Execute extraction in a dedicated subprocess using atomic temp-file IPC."""
    ctx = mp.get_context("spawn")
    with tempfile.TemporaryDirectory(prefix="apk_ipc_") as tmp_dir:
        res_path = Path(tmp_dir) / f"result_{uuid.uuid4().hex}.json"
        proc = ctx.Process(
            target=_worker_file_entry,
            args=(str(apk_path), inventory_record, str(res_path)),
        )
        proc.start()
        proc.join(timeout=timeout_sec)

        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=3)
            if proc.is_alive():
                proc.kill()
                proc.join(timeout=2)
            sid = inventory_record["sample_id"] if inventory_record else ""
            meta, _, _, _ = extract_metadata(apk_path, inventory_record=inventory_record)
            failed_row = {
                **meta,
                "extraction_status": "timeout",
                "manifest_parse_ok": False,
                "dex_parse_ok": False,
                "cert_parse_ok": False,
                "media_parse_ok": False,
                "native_parse_ok": False,
                "total_extract_s": float(timeout_sec),
            }
            raw_row = {"sample_id": sid, "sha256": meta.get("sha256", ""), "label": meta.get("label", -1)}
            return failed_row, raw_row, [{"sample_id": sid, "module": "worker", "error": f"TimeoutAfter({timeout_sec}s)"}]

        tag, payload = read_worker_result(res_path, proc.exitcode)
        if tag == "ok":
            return payload
        err_msg = str(payload)

        sid = inventory_record["sample_id"] if inventory_record else ""
        meta, _, _, _ = extract_metadata(apk_path, inventory_record=inventory_record)
        failed_row = {
            **meta,
            "extraction_status": "failed",
            "manifest_parse_ok": False,
            "dex_parse_ok": False,
            "cert_parse_ok": False,
            "media_parse_ok": False,
            "native_parse_ok": False,
            "total_extract_s": math.nan,
        }
        raw_row = {"sample_id": sid, "sha256": meta.get("sha256", ""), "label": meta.get("label", -1)}
        return failed_row, raw_row, [{"sample_id": sid, "module": "worker", "error": err_msg}]


def run_batch_extraction(
    inventory_records: list[dict[str, Any]],
    project_root: Path = PROJECT_ROOT,
    outputs_dir: Path = OUTPUTS_DIR,
    logs_dir: Path = LOGS_DIR,
    workers: int = DEFAULT_WORKERS,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
) -> dict[str, int]:
    """Incrementally extract features for a list of inventory records with memory-safe concurrency."""
    outputs_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        filename=str(logs_dir / "extraction.log"),
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    master_path = outputs_dir / "android_static_features.csv"
    raw_path = outputs_dir / "android_static_raw_features.csv"
    err_path = outputs_dir / "extraction_errors.csv"

    master_writer = None
    raw_writer = None
    master_fields: list[str] | None = None
    raw_fields: list[str] | None = None
    all_errors: list[dict[str, Any]] = []
    counts = {"total": len(inventory_records), "ok": 0, "partial": 0, "failed": 0, "timeout": 0}

    # Separate normal vs very large APKs (>150 MB) to bound memory
    normal_recs = [r for r in inventory_records if int(r.get("apk_size_bytes", 0)) <= LARGE_APK_THRESHOLD_BYTES]
    large_recs = [r for r in inventory_records if int(r.get("apk_size_bytes", 0)) > LARGE_APK_THRESHOLD_BYTES]
    ordered = normal_recs + large_recs

    with (
        open(master_path, "w", newline="", encoding="utf-8") as mf,
        open(raw_path, "w", newline="", encoding="utf-8") as rf,
    ):
        for rec in ordered:
            apk_path = project_root / rec["relative_apk_path"]
            m_row, r_row, errs = run_single_with_timeout(apk_path, rec, timeout_sec=timeout_sec)

            if master_fields is None:
                master_fields = list(m_row.keys())
                master_writer = csv.DictWriter(mf, fieldnames=master_fields, extrasaction="ignore")
                master_writer.writeheader()
            if raw_fields is None:
                raw_fields = list(r_row.keys())
                raw_writer = csv.DictWriter(rf, fieldnames=raw_fields, extrasaction="ignore")
                raw_writer.writeheader()

            master_writer.writerow(m_row)
            raw_writer.writerow(r_row)
            all_errors.extend(errs)
            st = m_row.get("extraction_status", "failed")
            counts[st] = counts.get(st, 0) + 1

    with open(err_path, "w", newline="", encoding="utf-8") as ef:
        ew = csv.DictWriter(ef, fieldnames=["sample_id", "module", "error"])
        ew.writeheader()
        ew.writerows(all_errors)

    logging.info("Batch complete: %s", counts)
    return counts

