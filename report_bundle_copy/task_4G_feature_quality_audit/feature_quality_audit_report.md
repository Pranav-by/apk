# Task 4G — Feature Quality Audit Report (Static Android Malware Dataset)

> **Project Root:** `/media/pranav/HP P900/apks`  
> **Scope:** Read-only quality audit of `outputs/full/` prior to ML dataset construction and model training.  
> **Reproducible Script:** `src/audit_feature_quality.py` (`python3 -m src.audit_feature_quality`)

---

## 1. Executive Summary

The finalized static dataset (`1,869` APKs: `1,041` benign, `828` malware) is **structurally intact, internally consistent, and suitable for leakage-safe ML dataset preparation**, provided specific **Critical** and **Warning** safeguards are applied before training:

- **Critical Findings (Must resolve before ML):**
  1. **OS-Version & SDK Imbalance:** Malware is concentrated in `Android12` (`68.71%` malware) and `Android13` (`54.94%`), whereas `Android16` is `92.19%` benign. `target_sdk_version` (`r = -0.4197`) and `min_sdk_version` (`r = -0.3020`) are the two strongest statistical correlates with the label—purely as sampling-skew proxies (`target_sdk_version` medians are identical for benign and malware within every OS folder). They **must** remain excluded from baseline ML inputs, and models must be evaluated per Android version.
  2. **`total_extract_s` Missing from `ML_EXCLUDED_COLUMNS`:** Marked `Audit-only` in `feature_dictionary.csv`, but omitted from `src/config.py`'s `ML_EXCLUDED_COLUMNS`. Must be added so only the `63` scalar ML-candidate features enter modeling.
  3. **Identifier & Signer/Package Leakage Risks:** `relative_apk_path` directly encodes `b/` or `m/`; `4` `package_name`s repeat within classes; `31` `raw_cert_sha256` fingerprints repeat across APKs (`7` cross-class). Splits must be group-aware (`StratifiedGroupKFold` on `package_name`, plus certificate-cluster sensitivity checks), and identifiers/paths/hashes must be excluded.
  4. **Missingness in 10 APKs (`6` failed, `4` partial) + Omitted Manifest Attributes:** Must be handled inside train-only `sklearn` pipelines (`SimpleImputer(..., add_indicator=True)`), never globally or silently replaced with `0`.

- **Warning Findings (Investigate / Monitor):**
  1. **2 Constant Features (`is_signed`, `signed_v2`) & 6 Near-Constant/Low-Variance Features:** `is_signed` and `signed_v2` are `100% True` across all `1,860` parsed APKs (`0` variance).
  2. **High Collinearity in DEX/Size Counts:** `88` feature pairs have Spearman `|r| >= 0.80` (e.g., `num_defined_methods` vs `num_method_ids` `r = 0.9985`).
  3. **Noise in Static String Indicators:** `raw_ips` matches ASN.1/OID prefixes (e.g., `1.3.6.1`), and `raw_urls` includes standard Android XML schema URLs (`http://schemas.android.com/apk/res/android`).
  4. **Naming/Unit Clarification:** `pct_short_class_names` is stored as a `0.0–1.0` fraction rather than `0–100%`.

---

## 2. Dataset Integrity Verification (`dataset_integrity_summary.csv`)

All **11/11** integrity checks **PASSED**:
- `android_static_features.csv`: `1,869 × 83` (`69` APK-extracted + `14` pipeline/status/label columns).
- `android_static_raw_features.csv`: `1,869 × 22` (`19` raw feature columns + `3` ID/label keys).
- `extraction_status.csv`: `1,869 × 16`.
- `documentation/feature_dictionary.csv`: `83 × 11` (covers 100% of `android_static_features.csv` columns).
- `0` duplicate `sample_id`s; `sample_id`s and `label`s match 100% across master, raw, and status CSVs.

---

## 3. Feature Distribution Analysis (`feature_distribution_summary.csv`)

Logical sanity checks across all `69` structured features:
- `negative_num_permissions`: `0`
- `negative_num_activities`: `0`
- `non_positive_apk_size`: `0`
- `dangerous_gt_total_perms`: `0`
- `pct_short_class_names > 1.0`: `0` (all in `[0.0, 1.0]`)
- `num_defined_methods > num_method_ids`: `0`
- `dex_to_apk_size_ratio > 1.0`: `776` APKs — **logically valid**, because `total_dex_size_bytes` measures uncompressed DEX bytes while `apk_size_bytes` is the compressed `.apk` ZIP archive size.

---

## 4. Missing-Value Analysis (`missing_value_report.csv`, `missing_values_chart.png`)

- **Genuine omitted manifest attributes:** `uses_cleartext_traffic_explicit` (`1,062` missing, `56.82%` — `1,055` omitted in `ok` APKs) and `allow_backup_explicit` (`489` missing, `26.16%` — `481` omitted in `ok` APKs).
- **Certificate extraction failures:** `9` missing (`0.48%` — `6` corrupt ZIPs + `3` `asn1crypto` X.509 replacement-character errors).
- **DEX/API/Network extraction failures:** `7` missing (`0.38%` — `6` corrupt ZIPs + `1` zeroed DEX magic `b'\x00\x00\x00\x00'`).
- **Manifest/Media/Native failures:** `6` missing (`0.32%` — `6` corrupt ZIPs only).
- **Complete (`0` missing):** `apk_size_bytes`.

---

## 5. Constant and Low-Variance Features (`constant_low_variance_features.csv`)

| Feature | Unique Values | Most Frequent Value | Most Frequent % | Flag | Action |
|---|---:|---|---:|---|---|
| `is_signed` | 1 | `True` | 100.00% | `constant` | Retain in raw/master; drop in baseline ML (zero variance) |
| `signed_v2` | 1 | `True` | 100.00% | `constant` | Retain in raw/master; drop in baseline ML (zero variance) |
| `is_debuggable` | 2 | `False` | 99.89% | `near_constant_>=99%` | Retain for investigation (rare high-precision signal) |
| `cert_is_self_issued` | 2 | `True` | 99.89% | `near_constant_>=99%` | Retain for investigation |
| `cert_status` | 2 | `signed` | 99.52% | `near_constant_>=99%` | Audit-only |
| `num_certificates` | 3 | `1.0` | 99.19% | `near_constant_>=99%` | Retain for investigation |
| `num_embedded_jar_apk` | 6 | `0.0` | 97.85% | `low_variance_>=95%` | Retain (malware payload indicator) |
| `api_ref_sms_count` | 10 | `0.0` | 97.53% | `low_variance_>=95%` | Retain (SMS malware indicator) |

---

## 6. Class-Wise Feature Comparisons (`class_wise_feature_comparison.csv`, `class_distribution_top_features.png`)

Using two-sided Mann–Whitney U tests with Benjamini–Hochberg FDR correction across all numeric/boolean features, the top 6 features by absolute rank-biserial effect size `|r|` are:
1. `target_sdk_version` (`r = -0.4197`, `p_BH = 0.0`) — **Audit-only** (OS-version skew proxy).
2. `min_sdk_version` (`r = -0.3020`, `p_BH = 0.0`) — **Audit-only** (OS-version skew proxy).
3. `signed_v1` (`r = +0.2136`, `p_BH = 0.0`) — higher in malware (correlates with older Android12/13 APKs; monitor).
4. `api_ref_dyn_load_count` (`r = +0.1961`, `p_BH = 0.0`) — higher in malware (legitimate static code-loading indicator).
5. `api_ref_telephony_count` (`r = +0.1806`, `p_BH = 0.0`) — higher in malware (legitimate static API indicator).
6. `version_code` (`r = -0.1544`, `p_BH = 8e-8`) — **Audit-only** (build recency proxy).

*(Note: Statistical significance alone does not establish predictive usefulness or rule out confounding by Android version.)*

---

## 7. Android Version Imbalance (`android_version_class_distribution.csv`, `android_version_distribution.png`)

| Version | Benign | Malware | Total | Benign % | Malware % | Benign `target_sdk` Median | Malware `target_sdk` Median |
|---|---:|---:|---:|---:|---:|---:|---:|
| `Android12` | 153 | 336 | 489 | 31.29% | 68.71% | 31.0 | 31.0 |
| `Android12L` | 174 | 127 | 301 | 57.81% | 42.19% | 32.0 | 32.0 |
| `Android13` | 178 | 217 | 395 | 45.06% | 54.94% | 33.0 | 33.0 |
| `Android14` | 173 | 73 | 246 | 70.33% | 29.67% | 34.0 | 34.0 |
| `Android15` | 186 | 60 | 246 | 75.61% | 24.39% | 35.0 | 35.0 |
| `Android16` | 177 | 15 | 192 | 92.19% | 7.81% | 36.0 | 36.0 |

Within every Android version folder, `target_sdk_version` medians are identical across benign and malware. Therefore, `target_sdk_version` and `min_sdk_version` must remain excluded from baseline ML models, and downstream evaluation should report per-version / leave-one-version-out metrics.

---

## 8. Data Leakage Assessment (`data_leakage_risk_report.csv`)

- **Exclude (Identifiers & Direct Leakage):** `sample_id`, `duplicate_group`, `sha256`, `apk_filename`, `relative_apk_path` (contains `b/`/`m/`), `raw_cert_sha256` (`31` repeated certs, `7` cross-class, max cluster `14`).
- **Retain as Metadata / Group Split Keys:** `package_name` (`4` repeated packages, `0` cross-class), `version_name`.
- **Exclude (Audit-Only):** `android_version`, `min_sdk_version`, `target_sdk_version`, `version_code`, `total_extract_s`, `extraction_status`, and all 5 `*_parse_ok` flags (`6` failed APKs are all benign).
- **Safe Candidate Predictors:** The `63` scalar ML-eligible features (with `signed_v1` monitored for OS-age confounding and `is_signed`/`signed_v2` dropped at modeling time due to zero variance).

---

## 9. Raw Feature Quality Analysis (`raw_feature_analysis.csv`)

- All `16` JSON-list columns have `0` internal duplicate tokens per APK.
- High-cardinality token spaces exist in `raw_activities` (`51,475` unique), `raw_urls` (`27,876` unique), `raw_domains` (`9,786` unique), `raw_native_libs` (`3,661` unique), and `raw_permissions` (`2,147` unique)—confirming that vocabulary vectorizers **must** be fit strictly on training folds with `min_df` / `max_features` thresholds.
- **Noise observed:** `raw_ips` top tokens include `1.3.6.1` (ASN.1 OID prefix matched by IPv4 regex); `raw_urls` is dominated by `http://schemas.android.com/apk/res/android` (`1,722` APKs).

---

## 10. Feature Dictionary Verification (`feature_dictionary_audit.csv`)

- All `83` main CSV columns are documented in `documentation/feature_dictionary.csv`.
- **1 Config Mismatch (`Critical`):** `total_extract_s` is `Audit-only` in `feature_dictionary.csv` but missing from `src/config.py`'s `ML_EXCLUDED_COLUMNS`.
- **5 Clarifications (`Warning`):** `pct_short_class_names` is a `0–1` fraction (not `0–100%`), and `num_icons`/`num_pictures`/`num_videos`/`num_audio_files` use project-specific ZIP heuristics.

---

## 11. Feature Correlation & Redundancy (`feature_correlation_matrix.csv`, `feature_correlation_heatmap.png`)

- `88` pairs among the `63` ML-eligible features have Spearman `|r| >= 0.80`:
  - `num_defined_methods` vs `num_method_ids`: `r = 0.9985`
  - `num_classes` vs `num_defined_methods`: `r = 0.9861`
  - `num_static_urls` vs `num_https_urls`: `r = 0.9560`; vs `num_http_urls`: `r = 0.8225`
  - `num_permissions` vs `num_dangerous_permissions`: `r = 0.7314`
  - `apk_size_bytes` vs `total_dex_size_bytes`: `r = 0.5236`
- No features were deleted in this audit; tree-based models tolerate collinearity, while linear/neural baselines should use regularization or VIF/PCA within training folds.

---

## 12. Recommended Actions Before ML Dataset Construction

1. **[Critical]** Add `"total_extract_s"` to `ML_EXCLUDED_COLUMNS` in `src/config.py` before running `src/ml_builder.py`.
2. **[Critical]** Use `StratifiedGroupKFold` grouped by `package_name` (and run a sensitivity check grouped by `raw_cert_sha256` / `android_version`).
3. **[Critical]** Keep `NaN` values intact in CSVs and apply `SimpleImputer(strategy="median", add_indicator=True)` + `CountVectorizer`/`TfidfVectorizer` **strictly inside training folds**.
4. **[Warning]** Drop zero-variance `is_signed` and `signed_v2` inside the training pipeline (`VarianceThreshold(0)`), and consider filtering `1.3.6.1`-style OIDs / `schemas.android.com` from raw network tokens if used in NLP/BoW features.

