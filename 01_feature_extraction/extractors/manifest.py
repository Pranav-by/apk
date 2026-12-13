"""Extractor 2: AndroidManifest.xml static features via Androguard 4.1.4."""

from __future__ import annotations

import math
from typing import Any

from src.config import DANGEROUS_PERMISSIONS

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _safe_int(val: Any) -> int | float:
    if val is None or val == "":
        return math.nan
    try:
        return int(val)
    except (TypeError, ValueError):
        return math.nan


def _parse_bool_attr(val: str | None) -> bool | float:
    if val is None:
        return math.nan
    low = str(val).strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return math.nan


def extract_manifest_features(apk: Any) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Extract manifest features from an opened Androguard APK object."""
    empty_feats: dict[str, Any] = {
        "package_name": None,
        "num_activities": math.nan,
        "num_services": math.nan,
        "num_receivers": math.nan,
        "num_providers": math.nan,
        "num_intent_actions": math.nan,
        "num_intent_categories": math.nan,
        "num_permissions": math.nan,
        "num_dangerous_permissions": math.nan,
        "num_declared_permissions": math.nan,
        "num_metadata": math.nan,
        "num_system_features": math.nan,
        "num_exported_activities_explicit": math.nan,
        "num_exported_services_explicit": math.nan,
        "num_exported_receivers_explicit": math.nan,
        "num_exported_providers_explicit": math.nan,
        "num_component_permissions": math.nan,
        "is_debuggable": math.nan,
        "allow_backup_explicit": math.nan,
        "uses_cleartext_traffic_explicit": math.nan,
        "min_sdk_version": math.nan,
        "target_sdk_version": math.nan,
        "version_code": math.nan,
        "version_name": None,
    }
    try:
        xml = apk.get_android_manifest_xml()
        if xml is None:
            return empty_feats, {}, False, "ManifestError: AndroidManifest.xml is None"

        package_name = apk.get_package() or None
        activities = list(apk.get_activities() or [])
        services = list(apk.get_services() or [])
        receivers = list(apk.get_receivers() or [])
        providers = list(apk.get_providers() or [])

        # Permissions: combine get_permissions() + <uses-permission-sdk-23>
        perms = set(apk.get_permissions() or [])
        for elem in xml.findall(".//uses-permission-sdk-23"):
            name = elem.get(f"{ANDROID_NS}name")
            if name:
                perms.add(name)
        sorted_perms = sorted(perms)
        dangerous_count = sum(1 for p in sorted_perms if p in DANGEROUS_PERMISSIONS)
        declared_perms = sorted(set(apk.get_declared_permissions() or []))

        # Intent actions & categories
        actions = sorted({
            el.get(f"{ANDROID_NS}name")
            for el in xml.findall(".//action")
            if el.get(f"{ANDROID_NS}name")
        })
        categories = sorted({
            el.get(f"{ANDROID_NS}name")
            for el in xml.findall(".//category")
            if el.get(f"{ANDROID_NS}name")
        })

        # Meta-data & uses-feature
        metadata_names = sorted({
            el.get(f"{ANDROID_NS}name")
            for el in xml.findall(".//meta-data")
            if el.get(f"{ANDROID_NS}name")
        })
        sys_features = sorted(set(apk.get_features() or []))

        # Explicit exported flags & component-level android:permission
        def _count_explicit_exported(tag: str) -> tuple[int, int]:
            exp_cnt = 0
            perm_cnt = 0
            for el in xml.findall(f".//{tag}"):
                if str(el.get(f"{ANDROID_NS}exported", "")).lower() == "true":
                    exp_cnt += 1
                if el.get(f"{ANDROID_NS}permission"):
                    perm_cnt += 1
            return exp_cnt, perm_cnt

        exp_act, p_act = _count_explicit_exported("activity")
        exp_srv, p_srv = _count_explicit_exported("service")
        exp_rcv, p_rcv = _count_explicit_exported("receiver")
        exp_prv, p_prv = _count_explicit_exported("provider")

        app_el = xml.find("application")
        is_debuggable: bool | float = False
        allow_backup_explicit: bool | float = math.nan
        cleartext_explicit: bool | float = math.nan
        if app_el is not None:
            dbg = _parse_bool_attr(app_el.get(f"{ANDROID_NS}debuggable"))
            is_debuggable = False if (isinstance(dbg, float) and math.isnan(dbg)) else dbg
            allow_backup_explicit = _parse_bool_attr(app_el.get(f"{ANDROID_NS}allowBackup"))
            cleartext_explicit = _parse_bool_attr(app_el.get(f"{ANDROID_NS}usesCleartextTraffic"))

        feats = {
            "package_name": package_name,
            "num_activities": len(activities),
            "num_services": len(services),
            "num_receivers": len(receivers),
            "num_providers": len(providers),
            "num_intent_actions": len(actions),
            "num_intent_categories": len(categories),
            "num_permissions": len(sorted_perms),
            "num_dangerous_permissions": dangerous_count,
            "num_declared_permissions": len(declared_perms),
            "num_metadata": len(metadata_names),
            "num_system_features": len(sys_features),
            "num_exported_activities_explicit": exp_act,
            "num_exported_services_explicit": exp_srv,
            "num_exported_receivers_explicit": exp_rcv,
            "num_exported_providers_explicit": exp_prv,
            "num_component_permissions": p_act + p_srv + p_rcv + p_prv,
            "is_debuggable": is_debuggable,
            "allow_backup_explicit": allow_backup_explicit,
            "uses_cleartext_traffic_explicit": cleartext_explicit,
            "min_sdk_version": _safe_int(apk.get_min_sdk_version()),
            "target_sdk_version": _safe_int(apk.get_target_sdk_version()),
            "version_code": _safe_int(apk.get_androidversion_code()),
            "version_name": apk.get_androidversion_name() or None,
        }
        raw = {
            "raw_permissions": sorted_perms,
            "raw_declared_permissions": declared_perms,
            "raw_activities": sorted(set(activities)),
            "raw_services": sorted(set(services)),
            "raw_receivers": sorted(set(receivers)),
            "raw_providers": sorted(set(providers)),
            "raw_intent_actions": actions,
            "raw_intent_categories": categories,
            "raw_metadata_names": metadata_names,
            "raw_system_features": sys_features,
        }
        return feats, raw, True, ""
    except Exception as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

