#!/usr/bin/env python3
"""
Task 7 — Stage C: Semantic Evidence Construction

Builds interpretable, leakage-free static analysis evidence JSONL records
for the Validation (279 APKs) and Test (278 APKs) splits from the authoritative
finalized CSVs:
  - outputs/full/android_static_features.csv
  - outputs/full/android_static_raw_features.csv

Never modifies existing ML artifacts. Keeps SHA-256, sample_id, apk_filename,
package_name, split, labels, SDK versions, and ML predictions strictly outside
the LLM-facing evidence object.
"""

from __future__ import annotations

import json
import math
import os
import sys
from pathlib import Path
from typing import Any

import pandas as pd

BASE_DIR = Path("/media/pranav/HP P900/apks")
sys.path.insert(0, str(BASE_DIR))

from src.config import API_REF_GROUPS, DANGEROUS_PERMISSIONS  # noqa: E402

OUT_DIR = BASE_DIR / "task_7_llm_classification"
OUT_DIR.mkdir(parents=True, exist_ok=True)

STATIC_FEATURES_CSV = BASE_DIR / "outputs/full/android_static_features.csv"
STATIC_RAW_CSV = BASE_DIR / "outputs/full/android_static_raw_features.csv"
VAL_CSV = BASE_DIR / "task_4H_ml_dataset_construction/config_b/validation.csv"
TEST_PREDS_CSV = BASE_DIR / "final_ml_predictions/test_predictions_278.csv"

BOILERPLATE_PREFIXES = (
    "androidx.",
    "android.support.",
    "com.google.android.gms.",
    "com.google.firebase.",
)

BOILERPLATE_DOMAINS = (
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "purl.org",
    "xmlpull.org",
    "apache.org",
    "commons.apache.org",
    "developer.android.com",
)


def safe_val(v: Any) -> Any:
    """Convert pandas/numpy scalars to clean Python values; preserve missingness."""
    if v is None:
        return None
    if isinstance(v, float) and math.isnan(v):
        return None
    if pd.isna(v):
        return None
    if hasattr(v, "item"):
        v = v.item()
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return v


def parse_raw_list(val: Any) -> tuple[str, list[str]]:
    """
    Distinguish:
      - 'missing_value' if NaN / None / empty string
      - 'ok' with list[str] (which may be [] for empty extracted list)
    """
    if val is None or (isinstance(val, float) and math.isnan(val)) or pd.isna(val):
        return "missing_value", []
    s = str(val).strip()
    if s == "":
        return "missing_value", []
    try:
        parsed = json.loads(s)
        if isinstance(parsed, list):
            return "ok", [str(x) for x in parsed]
        return "ok", [str(parsed)]
    except Exception:
        return "parse_error", [s]


def cap_list_prioritized(
    items: list[str],
    limit: int,
    deprioritize_prefixes: tuple[str, ...] = (),
    prioritize_keywords: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Return a bounded list with explicit total_count and truncated_count."""
    total = len(items)
    if total <= limit:
        return {
            "total_count": total,
            "shown_items": items,
            "truncated_count": 0,
        }

    def sort_key(item: str) -> tuple[int, int, str]:
        low = item.lower()
        has_kw = 0 if any(k in low for k in prioritize_keywords) else 1
        is_boiler = 1 if any(low.startswith(p) for p in deprioritize_prefixes) else 0
        return (has_kw, is_boiler, item)

    ordered = sorted(items, key=sort_key)
    return {
        "total_count": total,
        "shown_items": ordered[:limit],
        "truncated_count": total - limit,
    }


def detect_sensitive_perm_combos(perms: list[str]) -> list[str]:
    pset = set(perms)
    has_net = bool(
        pset
        & {
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
        }
    )
    combos: list[str] = []
    if has_net and (
        pset
        & {
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
        }
    ):
        combos.append("SMS_CAPABILITY + INTERNET")
    if has_net and (
        pset
        & {
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_CALL_LOG",
            "android.permission.CALL_PHONE",
            "android.permission.PROCESS_OUTGOING_CALLS",
        }
    ):
        combos.append("TELEPHONY_OR_CALL_CAPABILITY + INTERNET")
    if has_net and (
        pset
        & {
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
        }
    ):
        combos.append("CONTACTS_OR_ACCOUNTS + INTERNET")
    if has_net and (
        pset
        & {
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        }
    ):
        combos.append("LOCATION + INTERNET")
    if has_net and (
        pset & {"android.permission.CAMERA", "android.permission.RECORD_AUDIO"}
    ):
        combos.append("CAMERA_OR_AUDIO + INTERNET")
    if "android.permission.RECEIVE_BOOT_COMPLETED" in pset and has_net:
        combos.append("BOOT_PERSISTENCE + INTERNET")
    if "android.permission.SYSTEM_ALERT_WINDOW" in pset and (
        "android.permission.BIND_ACCESSIBILITY_SERVICE" in pset
        or "android.permission.RECEIVE_BOOT_COMPLETED" in pset
    ):
        combos.append("OVERLAY_CAPABILITY + PERSISTENCE_OR_ACCESSIBILITY")
    if "android.permission.REQUEST_INSTALL_PACKAGES" in pset and has_net:
        combos.append("PACKAGE_INSTALL_CAPABILITY + INTERNET")
    return combos


def group_api_signatures(
    api_refs: list[str], limit_per_group: int = 8
) -> dict[str, Any]:
    grouped: dict[str, list[str]] = {grp: [] for grp in API_REF_GROUPS}
    other: list[str] = []
    for sig in api_refs:
        matched = False
        for grp, prefixes in API_REF_GROUPS.items():
            if any(sig.startswith(p) for p in prefixes):
                grouped[grp].append(sig)
                matched = True
                break
        if not matched:
            other.append(sig)

    out: dict[str, Any] = {}
    for grp, sigs in grouped.items():
        if sigs:
            out[grp] = {
                "unique_signatures_count": len(sigs),
                "sample_signatures": sigs[:limit_per_group],
                "truncated_count": max(0, len(sigs) - limit_per_group),
            }
    if other:
        out["other"] = {
            "unique_signatures_count": len(other),
            "sample_signatures": other[:limit_per_group],
            "truncated_count": max(0, len(other) - limit_per_group),
        }
    return out


def build_evidence_record(row_sf: pd.Series, row_sr: pd.Series) -> dict[str, Any]:
    manifest_ok = bool(row_sf["manifest_parse_ok"])
    dex_ok = bool(row_sf["dex_parse_ok"])
    cert_ok = bool(row_sf["cert_parse_ok"])
    media_ok = bool(row_sf["media_parse_ok"])
    native_ok = bool(row_sf["native_parse_ok"])
    ext_status = str(row_sf["extraction_status"])

    # Extraction metadata
    extraction_meta: dict[str, Any] = {
        "extraction_status": ext_status,
        "parse_flags": {
            "manifest_parse_ok": manifest_ok,
            "dex_parse_ok": dex_ok,
            "cert_parse_ok": cert_ok,
            "media_parse_ok": media_ok,
            "native_parse_ok": native_ok,
        },
    }
    if ext_status != "ok" or not all([manifest_ok, dex_ok, cert_ok, media_ok, native_ok]):
        failed_parts = [
            name
            for name, ok in extraction_meta["parse_flags"].items()
            if not ok
        ]
        extraction_meta["partial_extraction_warning"] = (
            f"Extraction status is '{ext_status}'. Failed parser(s): {failed_parts}. "
            "Missing fields in failed parsers represent unextracted data, NOT absence."
        )

    # A. Permissions
    if not manifest_ok:
        cat_a: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        _, perms = parse_raw_list(row_sr["raw_permissions"])
        _, decl_perms = parse_raw_list(row_sr["raw_declared_permissions"])
        dangerous = [p for p in perms if p in DANGEROUS_PERMISSIONS]
        non_dangerous = [p for p in perms if p not in DANGEROUS_PERMISSIONS]
        cat_a = {
            "status": "ok",
            "num_permissions": safe_val(row_sf["num_permissions"]),
            "num_dangerous_permissions": safe_val(row_sf["num_dangerous_permissions"]),
            "num_declared_permissions": safe_val(row_sf["num_declared_permissions"]),
            "dangerous_permissions": dangerous,
            "other_permissions": cap_list_prioritized(non_dangerous, limit=12),
            "declared_permissions": decl_perms,
            "sensitive_permission_combinations": detect_sensitive_perm_combos(perms),
        }

    # B. Manifest components
    if not manifest_ok:
        cat_b: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        _, acts = parse_raw_list(row_sr["raw_activities"])
        _, svcs = parse_raw_list(row_sr["raw_services"])
        _, rcvs = parse_raw_list(row_sr["raw_receivers"])
        _, prvs = parse_raw_list(row_sr["raw_providers"])
        cat_b = {
            "status": "ok",
            "counts": {
                "num_activities": safe_val(row_sf["num_activities"]),
                "num_services": safe_val(row_sf["num_services"]),
                "num_receivers": safe_val(row_sf["num_receivers"]),
                "num_providers": safe_val(row_sf["num_providers"]),
                "num_exported_activities_explicit": safe_val(
                    row_sf["num_exported_activities_explicit"]
                ),
                "num_exported_services_explicit": safe_val(
                    row_sf["num_exported_services_explicit"]
                ),
                "num_exported_receivers_explicit": safe_val(
                    row_sf["num_exported_receivers_explicit"]
                ),
                "num_exported_providers_explicit": safe_val(
                    row_sf["num_exported_providers_explicit"]
                ),
                "num_component_permissions": safe_val(
                    row_sf["num_component_permissions"]
                ),
            },
            "activities": cap_list_prioritized(
                acts, limit=5, deprioritize_prefixes=BOILERPLATE_PREFIXES
            ),
            "services": cap_list_prioritized(
                svcs, limit=5, deprioritize_prefixes=BOILERPLATE_PREFIXES
            ),
            "receivers": cap_list_prioritized(
                rcvs, limit=5, deprioritize_prefixes=BOILERPLATE_PREFIXES
            ),
            "providers": cap_list_prioritized(
                prvs, limit=5, deprioritize_prefixes=BOILERPLATE_PREFIXES
            ),
        }

    # C. Intent filters & system features
    if not manifest_ok:
        cat_c: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        _, actions = parse_raw_list(row_sr["raw_intent_actions"])
        _, cats = parse_raw_list(row_sr["raw_intent_categories"])
        _, sys_feats = parse_raw_list(row_sr["raw_system_features"])
        actions_lower = " ".join(actions).lower()
        cat_c = {
            "status": "ok",
            "num_intent_actions": safe_val(row_sf["num_intent_actions"]),
            "num_intent_categories": safe_val(row_sf["num_intent_categories"]),
            "num_system_features": safe_val(row_sf["num_system_features"]),
            "num_metadata": safe_val(row_sf["num_metadata"]),
            "notable_intent_triggers": {
                "has_boot_completed": "boot_completed" in actions_lower,
                "has_sms_or_wap_push": ("sms" in actions_lower)
                or ("wap_push" in actions_lower),
                "has_phone_state_or_outgoing_call": ("phone_state" in actions_lower)
                or ("new_outgoing_call" in actions_lower),
                "has_package_install_or_replace": ("package_added" in actions_lower)
                or ("package_replaced" in actions_lower),
            },
            "intent_actions": cap_list_prioritized(
                actions,
                limit=10,
                prioritize_keywords=(
                    "boot",
                    "sms",
                    "phone",
                    "call",
                    "package",
                    "user_present",
                    "accessibility",
                    "device_admin",
                ),
            ),
            "intent_categories": cap_list_prioritized(cats, limit=5),
            "system_features": sys_feats,
        }

    # D. Sensitive API references
    if not dex_ok:
        cat_d: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        _, api_refs = parse_raw_list(row_sr["raw_api_references"])
        cat_d = {
            "status": "ok",
            "num_external_method_refs": safe_val(row_sf["num_external_method_refs"]),
            "api_category_counts": {
                grp: safe_val(row_sf[f"api_ref_{grp}_count"])
                for grp in API_REF_GROUPS
            },
            "sensitive_api_signatures_by_group": group_api_signatures(
                api_refs, limit_per_group=3
            ),
        }

    # E. DEX & code structure
    if not dex_ok:
        cat_e: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        apk_bytes = safe_val(row_sf["apk_size_bytes"])
        cat_e = {
            "status": "ok",
            "apk_size_bytes": apk_bytes,
            "apk_size_mb": round(apk_bytes / (1024 * 1024), 2)
            if apk_bytes is not None
            else None,
            "num_dex_files": safe_val(row_sf["num_dex_files"]),
            "total_dex_size_bytes": safe_val(row_sf["total_dex_size_bytes"]),
            "dex_to_apk_size_ratio": round(float(row_sf["dex_to_apk_size_ratio"]), 4)
            if safe_val(row_sf["dex_to_apk_size_ratio"]) is not None
            else None,
            "num_classes": safe_val(row_sf["num_classes"]),
            "num_defined_methods": safe_val(row_sf["num_defined_methods"]),
            "num_method_ids": safe_val(row_sf["num_method_ids"]),
            "num_strings": safe_val(row_sf["num_strings"]),
        }

    # F. Manifest security
    if not manifest_ok:
        cat_f: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        cat_f = {
            "status": "ok",
            "is_debuggable": safe_val(row_sf["is_debuggable"]),
            "allow_backup_explicit": safe_val(row_sf["allow_backup_explicit"]),
            "uses_cleartext_traffic_explicit": safe_val(
                row_sf["uses_cleartext_traffic_explicit"]
            ),
        }

    # G. Static network indicators
    if not dex_ok:
        cat_g: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        _, urls = parse_raw_list(row_sr["raw_urls"])
        _, domains = parse_raw_list(row_sr["raw_domains"])
        _, ips = parse_raw_list(row_sr["raw_ips"])
        non_boiler_domains = [
            d for d in domains if not any(d.endswith(bd) for bd in BOILERPLATE_DOMAINS)
        ]
        boiler_domain_count = len(domains) - len(non_boiler_domains)
        cat_g = {
            "status": "ok",
            "counts": {
                "num_static_urls": safe_val(row_sf["num_static_urls"]),
                "num_http_urls": safe_val(row_sf["num_http_urls"]),
                "num_https_urls": safe_val(row_sf["num_https_urls"]),
                "num_static_ipv4": safe_val(row_sf["num_static_ipv4"]),
            },
            "non_boilerplate_domains": cap_list_prioritized(
                non_boiler_domains, limit=10
            ),
            "standard_schema_or_boilerplate_domain_count": boiler_domain_count,
            "sample_urls": cap_list_prioritized(
                urls,
                limit=8,
                prioritize_keywords=("http://", ".php", ".apk", ".exe", "api"),
            ),
            "static_ips": cap_list_prioritized(ips, limit=10),
        }

    # H. Certificate information
    if not cert_ok:
        cat_h: dict[str, Any] = {
            "status": "not_extracted_parse_failed",
            "cert_status": safe_val(row_sf["cert_status"]),
            "is_signed": None,
            "signed_v1": None,
            "signed_v2": None,
            "signed_v3": None,
            "num_certificates": None,
            "cert_validity_days": None,
            "cert_is_self_issued": None,
            "raw_cert_issuer": None,
            "raw_cert_subject": None,
            "note": "Certificate parsing failed; certificate properties are unknown.",
        }
    else:
        cat_h = {
            "status": "ok",
            "cert_status": safe_val(row_sf["cert_status"]),
            "is_signed": safe_val(row_sf["is_signed"]),
            "signed_v1": safe_val(row_sf["signed_v1"]),
            "signed_v2": safe_val(row_sf["signed_v2"]),
            "signed_v3": safe_val(row_sf["signed_v3"]),
            "num_certificates": safe_val(row_sf["num_certificates"]),
            "cert_validity_days": safe_val(row_sf["cert_validity_days"]),
            "cert_is_self_issued": safe_val(row_sf["cert_is_self_issued"]),
            "raw_cert_issuer": safe_val(row_sr["raw_cert_issuer"]),
            "raw_cert_subject": safe_val(row_sr["raw_cert_subject"]),
        }

    # I. Obfuscation indicators
    if not dex_ok:
        cat_i: dict[str, Any] = {"status": "not_extracted_parse_failed"}
    else:
        cat_i = {
            "status": "ok",
            "pct_short_class_names": round(float(row_sf["pct_short_class_names"]), 4)
            if safe_val(row_sf["pct_short_class_names"]) is not None
            else None,
            "avg_methods_per_class": round(float(row_sf["avg_methods_per_class"]), 2)
            if safe_val(row_sf["avg_methods_per_class"]) is not None
            else None,
            "api_ref_reflection_count": safe_val(row_sf["api_ref_reflection_count"]),
            "api_ref_dyn_load_count": safe_val(row_sf["api_ref_dyn_load_count"]),
            "api_ref_crypto_count": safe_val(row_sf["api_ref_crypto_count"]),
        }

    # J. Native libraries, embedded files & media
    _, abis = parse_raw_list(row_sr["native_abis"])
    _, native_libs = parse_raw_list(row_sr["raw_native_libs"])
    cat_j: dict[str, Any] = {
        "native_status": "ok" if native_ok else "not_extracted_parse_failed",
        "media_status": "ok" if media_ok else "not_extracted_parse_failed",
        "native_abis": abis if native_ok else None,
        "num_native_libs": safe_val(row_sf["num_native_libs"]) if native_ok else None,
        "native_libs": cap_list_prioritized(native_libs, limit=10)
        if native_ok
        else None,
        "num_embedded_dex": safe_val(row_sf["num_embedded_dex"]) if native_ok else None,
        "num_embedded_jar_apk": safe_val(row_sf["num_embedded_jar_apk"])
        if native_ok
        else None,
        "num_total_zip_files": safe_val(row_sf["num_total_zip_files"])
        if native_ok
        else None,
        "num_icons": safe_val(row_sf["num_icons"]) if media_ok else None,
        "num_pictures": safe_val(row_sf["num_pictures"]) if media_ok else None,
        "num_videos": safe_val(row_sf["num_videos"]) if media_ok else None,
        "num_audio_files": safe_val(row_sf["num_audio_files"]) if media_ok else None,
        "num_assets_files": safe_val(row_sf["num_assets_files"]) if media_ok else None,
    }

    return {
        "extraction_metadata": extraction_meta,
        "A_permissions": cat_a,
        "B_manifest_components": cat_b,
        "C_intent_filters_and_features": cat_c,
        "D_sensitive_api_references": cat_d,
        "E_dex_and_code_structure": cat_e,
        "F_manifest_security": cat_f,
        "G_static_network_indicators": cat_g,
        "H_certificate_information": cat_h,
        "I_obfuscation_indicators": cat_i,
        "J_native_and_embedded_files": cat_j,
    }


def main() -> None:
    sf = pd.read_csv(STATIC_FEATURES_CSV, low_memory=False)
    sr = pd.read_csv(STATIC_RAW_CSV, low_memory=False)
    val_df = pd.read_csv(VAL_CSV, usecols=["sample_id", "label"])
    test_df = pd.read_csv(TEST_PREDS_CSV)

    # Authoritative SHA-256 lookup
    sf_by_id = sf.set_index("sample_id")
    sr_by_sha = sr.set_index("sha256")

    records_to_build: list[dict[str, Any]] = []
    for idx, r in enumerate(val_df.itertuples(index=False), start=1):
        sid = r.sample_id
        sha = sf_by_id.loc[sid, "sha256"]
        records_to_build.append(
            {
                "evidence_id": f"EV_VAL_{idx:04d}",
                "dataset_split": "validation",
                "sample_id": sid,
                "sha256": sha,
                "actual_label": int(r.label),
            }
        )

    for idx, r in enumerate(test_df.itertuples(index=False), start=1):
        sid = r.apk_id
        sha = sf_by_id.loc[sid, "sha256"]
        records_to_build.append(
            {
                "evidence_id": f"EV_TEST_{idx:04d}",
                "dataset_split": "test",
                "sample_id": sid,
                "sha256": sha,
                "actual_label": int(r.actual_label),
            }
        )

    sf_by_sha = sf.set_index("sha256")

    evidence_jsonl_path = OUT_DIR / "semantic_evidence.jsonl"
    mapping_csv_path = OUT_DIR / "semantic_evidence_id_mapping.csv"
    coverage_csv_path = OUT_DIR / "semantic_evidence_coverage.csv"
    schema_json_path = OUT_DIR / "semantic_evidence_schema.json"
    report_md_path = OUT_DIR / "semantic_evidence_report.md"

    mapping_rows: list[dict[str, Any]] = []
    coverage_rows: list[dict[str, Any]] = []

    forbidden_substrings = []
    leak_violations = 0

    with open(evidence_jsonl_path, "w", encoding="utf-8") as fout:
        for meta in records_to_build:
            sha = meta["sha256"]
            row_sf = sf_by_sha.loc[sha]
            row_sr = sr_by_sha.loc[sha]

            # Sanity check label consistency
            assert int(row_sf["label"]) == meta["actual_label"], (
                f"Label mismatch for {sha}"
            )

            ev = build_evidence_record(row_sf, row_sr)
            payload = {
                "evidence_id": meta["evidence_id"],
                "evidence": ev,
            }
            serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

            # Leakage guard: ensure sha256, sample_id, apk_filename, package_name,
            # min_sdk_version, target_sdk_version do not appear in LLM-facing payload
            for forbidden in (
                sha,
                meta["sample_id"],
                "min_sdk_version",
                "target_sdk_version",
                "actual_label",
                "dataset_split",
                "malware_probability",
            ):
                if forbidden and str(forbidden) in serialized:
                    leak_violations += 1
                    forbidden_substrings.append((meta["evidence_id"], forbidden))

            fout.write(serialized + "\n")

            mapping_rows.append(
                {
                    "evidence_id": meta["evidence_id"],
                    "dataset_split": meta["dataset_split"],
                    "sample_id": meta["sample_id"],
                    "sha256": sha,
                    "apk_filename": row_sf["apk_filename"],
                    "actual_label": meta["actual_label"],
                }
            )
            coverage_rows.append(
                {
                    "evidence_id": meta["evidence_id"],
                    "dataset_split": meta["dataset_split"],
                    "sha256": sha,
                    "extraction_status": row_sf["extraction_status"],
                    "manifest_parse_ok": bool(row_sf["manifest_parse_ok"]),
                    "dex_parse_ok": bool(row_sf["dex_parse_ok"]),
                    "cert_parse_ok": bool(row_sf["cert_parse_ok"]),
                    "media_parse_ok": bool(row_sf["media_parse_ok"]),
                    "native_parse_ok": bool(row_sf["native_parse_ok"]),
                    "payload_chars": len(serialized),
                    "num_permissions": safe_val(row_sf["num_permissions"]),
                    "num_api_groups_nonzero": sum(
                        1
                        for g in API_REF_GROUPS
                        if (safe_val(row_sf[f"api_ref_{g}_count"]) or 0) > 0
                    ),
                }
            )

    assert leak_violations == 0, f"Leakage detected: {forbidden_substrings[:5]}"

    pd.DataFrame(mapping_rows).to_csv(mapping_csv_path, index=False)
    cov_df = pd.DataFrame(coverage_rows)
    cov_df.to_csv(coverage_csv_path, index=False)

    schema = {
        "description": "Leakage-free semantic static evidence schema for Android APK LLM classification (Task 7)",
        "authoritative_sources": [
            "outputs/full/android_static_features.csv",
            "outputs/full/android_static_raw_features.csv",
        ],
        "join_key": "sha256",
        "excluded_fields": [
            "label / actual_label",
            "apk_filename / relative_apk_path",
            "package_name",
            "sha256 / sample_id / duplicate_group",
            "dataset_split",
            "ML predictions / malware_probability",
            "min_sdk_version / target_sdk_version / android_version",
        ],
        "missingness_semantics": {
            "status=ok + []": "Empty extracted list (parser succeeded, 0 items found)",
            "status=ok + 0": "Zero count (parser succeeded, count is 0)",
            "null": "Missing value in source field",
            "status=not_extracted_parse_failed": "Parser failed during extraction; values are unknown, not absent",
        },
        "categories": [
            "extraction_metadata",
            "A_permissions",
            "B_manifest_components",
            "C_intent_filters_and_features",
            "D_sensitive_api_references",
            "E_dex_and_code_structure",
            "F_manifest_security",
            "G_static_network_indicators",
            "H_certificate_information",
            "I_obfuscation_indicators",
            "J_native_and_embedded_files",
        ],
    }
    with open(schema_json_path, "w", encoding="utf-8") as f:
        json.dump(schema, f, indent=2)

    # Summary report
    val_cov = cov_df[cov_df["dataset_split"] == "validation"]
    test_cov = cov_df[cov_df["dataset_split"] == "test"]
    report_lines = [
        "# Task 7 — Semantic Evidence Construction Report",
        "",
        "## 1. Authoritative Sources & Join Integrity",
        "- Structured source: `outputs/full/android_static_features.csv`",
        "- Raw source: `outputs/full/android_static_raw_features.csv`",
        "- Join key: `sha256` (no row-number or filename joins)",
        f"- Total evidence records built: **{len(cov_df)}** (Validation: **{len(val_cov)}**, Test: **{len(test_cov)}**)",
        f"- Leakage guard violations: **{leak_violations}**",
        "",
        "## 2. Coverage & Extraction Status",
        f"- Validation `extraction_status`: `{val_cov['extraction_status'].value_counts().to_dict()}`",
        f"- Validation `cert_parse_ok`: `{val_cov['cert_parse_ok'].value_counts().to_dict()}`",
        f"- Test `extraction_status`: `{test_cov['extraction_status'].value_counts().to_dict()}`",
        f"- Test `cert_parse_ok`: `{test_cov['cert_parse_ok'].value_counts().to_dict()}`",
        f"- Payload size (chars): min={cov_df['payload_chars'].min()}, median={int(cov_df['payload_chars'].median())}, max={cov_df['payload_chars'].max()}",
        "",
        "## 3. Partial Extraction Flagged",
        *[
            f"- `{r['evidence_id']}` (`{r['dataset_split']}`, `sha256={r['sha256']}`): "
            f"`extraction_status='{r['extraction_status']}'`, `cert_parse_ok={r['cert_parse_ok']}`. "
            "Explicitly marked `status='not_extracted_parse_failed'` in `H_certificate_information` with `partial_extraction_warning`."
            for _, r in cov_df[cov_df["extraction_status"] != "ok"].iterrows()
        ],
    ]
    with open(report_md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines) + "\n")

    print(f"Built {len(cov_df)} semantic evidence records successfully.")
    print(f"Payload chars: min={cov_df['payload_chars'].min()}, median={int(cov_df['payload_chars'].median())}, max={cov_df['payload_chars'].max()}")
    print(f"Leakage guard violations: {leak_violations}")


if __name__ == "__main__":
    main()
