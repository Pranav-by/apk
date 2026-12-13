"""Extractor 6: Static network indicators from DEX string tables (not runtime traffic)."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlparse

from src.extractors.dex_structure import DexTables

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)


def extract_network_indicators(
    dex_tables: list[DexTables],
    dex_parse_ok: bool,
) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Extract distinct static URLs, IPv4 addresses, and domains from DEX strings."""
    empty_feats: dict[str, Any] = {
        "num_static_urls": math.nan,
        "num_http_urls": math.nan,
        "num_https_urls": math.nan,
        "num_static_ipv4": math.nan,
    }
    if not dex_parse_ok:
        return empty_feats, {}, False, "Skipped: DEX parsing failed"

    try:
        urls: set[str] = set()
        http_urls: set[str] = set()
        https_urls: set[str] = set()
        domains: set[str] = set()
        ips: set[str] = set()

        for tbl in dex_tables:
            for s in tbl.strings:
                if "http://" in s or "https://" in s or "HTTP://" in s or "HTTPS://" in s:
                    for u in _URL_RE.findall(s):
                        urls.add(u)
                        low = u.lower()
                        if low.startswith("http://"):
                            http_urls.add(u)
                        elif low.startswith("https://"):
                            https_urls.add(u)
                        try:
                            host = urlparse(u).hostname
                            if host and not _IPV4_RE.fullmatch(host):
                                domains.add(host.lower())
                        except ValueError:
                            pass
                if "." in s:
                    for ip in _IPV4_RE.findall(s):
                        ips.add(ip)

        feats = {
            "num_static_urls": len(urls),
            "num_http_urls": len(http_urls),
            "num_https_urls": len(https_urls),
            "num_static_ipv4": len(ips),
        }
        raw = {
            "raw_urls": sorted(urls),
            "raw_domains": sorted(domains),
            "raw_ips": sorted(ips),
        }
        return feats, raw, True, ""
    except Exception as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

