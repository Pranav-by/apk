"""Extractor 5: Static API references from parsed DEX tables (never runtime execution)."""

from __future__ import annotations

import math
from typing import Any

from src.config import API_REF_GROUPS
from src.extractors.dex_structure import DexTables


def extract_api_references(
    dex_tables: list[DexTables],
    dex_parse_ok: bool,
) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Count static external API references per category from DEX method_ids."""
    empty_feats: dict[str, Any] = {
        f"api_ref_{grp}_count": math.nan for grp in API_REF_GROUPS
    }
    empty_feats["num_external_method_refs"] = math.nan

    if not dex_parse_ok:
        return empty_feats, {}, False, "Skipped: DEX parsing failed"

    try:
        group_counts: dict[str, int] = {grp: 0 for grp in API_REF_GROUPS}
        matched_signatures: set[str] = set()
        external_refs = 0

        for tbl in dex_tables:
            defined = tbl.defined_class_type_idxs
            types = tbl.types
            for class_idx, method_name in tbl.method_ids:
                if class_idx in defined:
                    continue
                external_refs += 1
                desc = types[class_idx]
                for grp, prefixes in API_REF_GROUPS.items():
                    if any(desc.startswith(p) for p in prefixes):
                        group_counts[grp] += 1
                        matched_signatures.add(f"{desc}->{method_name}")

        feats: dict[str, Any] = {
            f"api_ref_{grp}_count": cnt for grp, cnt in group_counts.items()
        }
        feats["num_external_method_refs"] = external_refs
        raw = {"raw_api_references": sorted(matched_signatures)}
        return feats, raw, True, ""
    except Exception as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

