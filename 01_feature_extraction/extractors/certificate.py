"""Extractor 8: APK signing certificate metadata (parsing only, not verification)."""

from __future__ import annotations

import math
from typing import Any


def extract_certificate_features(apk: Any) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Extract certificate presence and metadata without claiming cryptographic verification."""
    empty_feats: dict[str, Any] = {
        "cert_status": "parse_failed",
        "is_signed": math.nan,
        "signed_v1": math.nan,
        "signed_v2": math.nan,
        "signed_v3": math.nan,
        "num_certificates": math.nan,
        "cert_validity_days": math.nan,
        "cert_is_self_issued": math.nan,
    }
    try:
        v1 = bool(apk.is_signed_v1())
        v2 = bool(apk.is_signed_v2())
        v3 = bool(apk.is_signed_v3())
        signed = bool(apk.is_signed())
        certs = list(apk.get_certificates() or [])

        if not signed and not certs:
            feats = {
                "cert_status": "unsigned",
                "is_signed": False,
                "signed_v1": v1,
                "signed_v2": v2,
                "signed_v3": v3,
                "num_certificates": 0,
                "cert_validity_days": math.nan,
                "cert_is_self_issued": math.nan,
            }
            raw = {
                "raw_cert_sha256": None,
                "raw_cert_issuer": None,
                "raw_cert_subject": None,
            }
            return feats, raw, True, ""

        cert = certs[0] if certs else None
        validity_days: int | float = math.nan
        self_issued: bool | float = math.nan
        cert_sha256: str | None = None
        cert_issuer: str | None = None
        cert_subject: str | None = None

        if cert is not None:
            cert_sha256 = cert.sha256.hex() if isinstance(cert.sha256, bytes) else str(cert.sha256)
            cert_issuer = cert.issuer.human_friendly
            cert_subject = cert.subject.human_friendly
            self_issued = bool(cert.issuer == cert.subject)
            try:
                validity_days = int((cert.not_valid_after - cert.not_valid_before).days)
            except Exception:
                validity_days = math.nan

        feats = {
            "cert_status": "signed" if signed else "unknown",
            "is_signed": signed,
            "signed_v1": v1,
            "signed_v2": v2,
            "signed_v3": v3,
            "num_certificates": len(certs),
            "cert_validity_days": validity_days,
            "cert_is_self_issued": self_issued,
        }
        raw = {
            "raw_cert_sha256": cert_sha256,
            "raw_cert_issuer": cert_issuer,
            "raw_cert_subject": cert_subject,
        }
        return feats, raw, True, ""
    except Exception as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

