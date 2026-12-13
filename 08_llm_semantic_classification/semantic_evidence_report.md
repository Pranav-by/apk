# Task 7 — Semantic Evidence Construction Report

## 1. Authoritative Sources & Join Integrity
- Structured source: `outputs/full/android_static_features.csv`
- Raw source: `outputs/full/android_static_raw_features.csv`
- Join key: `sha256` (no row-number or filename joins)
- Total evidence records built: **557** (Validation: **279**, Test: **278**)
- Leakage guard violations: **0**

## 2. Coverage & Extraction Status
- Validation `extraction_status`: `{'ok': 279}`
- Validation `cert_parse_ok`: `{True: 279}`
- Test `extraction_status`: `{'ok': 277, 'partial': 1}`
- Test `cert_parse_ok`: `{True: 277, False: 1}`
- Payload size (chars): min=4372, median=9094, max=11115

## 3. Partial Extraction Flagged
- `EV_TEST_0090` (`test`, `sha256=00a44bbc7aed2e5498650600383c5b226856e1f7e063b801373cd511086dba1c`): `extraction_status='partial'`, `cert_parse_ok=False`. Explicitly marked `status='not_extracted_parse_failed'` in `H_certificate_information` with `partial_extraction_warning`.
