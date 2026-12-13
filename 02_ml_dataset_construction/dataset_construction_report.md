# Task 4H — Leakage-Resistant ML Dataset Construction Report

> **Reproducible Script:** `task_4H_ml_dataset_construction/prepare_ml_dataset.py`  
> **Random Seed:** `42`  
> **Scope:** Dataset preparation only; no ML models trained.

---

## 1. Sample Inclusion & Exclusion
- **Total inventory APKs:** `1,869` (`1,041` benign, `828` malware).
- **Included (`1,863` APKs):** `1,035` benign, `828` malware (`1,859` `ok` + `4` `partial`).
- **Excluded (`6` APKs — `excluded_samples.csv`):** All `6` `extraction_status == "failed"` benign APKs (`65bd557b3abd33a2`, `6e132a278d020641`, `d3a68c178f821939`, `e616cd2eaa720dbf`, `ebaf6a9bcd6d751a`, `f30a89d3bb045e4a`), which are truncated/corrupt ZIP files on disk with 100% missing extracted features.

## 2. Connected Duplicate Groups (`duplicate_group_analysis.csv`)
- Built connected components across `sha256`, `duplicate_group`, `package_name`, and `raw_cert_sha256`.
- **Total connected groups:** `1,808` across `1,863` usable APKs (`31` multi-sample groups, `1,777` singleton groups).
- **Cross-class connected groups:** `7` groups contain both benign and malware APKs (driven by shared signing certificates such as debug/generic certs). None were silently discarded; each entire connected component was kept within a single split.

## 3. Train / Validation / Test Splitting (`split_distribution_summary.csv`, `split_config.json`)
- **Method:** `StratifiedGroupKFold(n_splits=20, shuffle=True, random_state=42)` grouped by `connected_group_id` (`14` folds train, `3` folds validation, `3` folds test).

| Split | Samples | % of Usable | Benign | Malware | Malware % | Connected Groups |
|---|---:|---:|---:|---:|---:|---:|
| **Train** | 1,306 | 70.10% | 726 | 580 | 44.41% | 1,263 |
| **Validation** | 279 | 14.98% | 155 | 124 | 44.44% | 270 |
| **Test** | 278 | 14.92% | 154 | 124 | 44.60% | 275 |
| **Total** | **1,863** | **100.00%** | **1,035** | **828** | **44.44%** | **1,808** |

## 4. Leakage Verification (`leakage_verification_report.csv`)
- **18/18 checks `PASS`:** `0` overlap between `train`, `validation`, and `test` for `sample_id`, `sha256`, `duplicate_group`, `package_name`, `raw_cert_sha256`, and `connected_group_id`.

## 5. Feature Inclusion & Configurations (`feature_inclusion_exclusion_report.csv`)
- **Always excluded (`18` columns):** `sample_id`, `duplicate_group`, `apk_filename`, `relative_apk_path`, `sha256`, `package_name`, `version_name`, `label`, `android_version`, `extraction_status`, `manifest_parse_ok`, `dex_parse_ok`, `cert_parse_ok`, `media_parse_ok`, `native_parse_ok`, `total_extract_s`, `cert_status`, `version_code`. (Raw columns in `android_static_raw_features.csv` are kept separate.)
- **Configuration A (`config_a/` — Standard Structured):** `65` input features (includes `min_sdk_version`, `target_sdk_version`) → `101` preprocessed features (`65` + `36` missingness indicators) + `sample_id`, `label` = `103` CSV columns.
- **Configuration B (`config_b/` — SDK-Excluded):** `63` input features (excludes `min_sdk_version`, `target_sdk_version`) → `99` preprocessed features (`63` + `36` missingness indicators) + `sample_id`, `label` = `101` CSV columns.

## 6. Missing Values & Preprocessing (`missing_value_preprocessing_report.csv`, `preprocessing_summary.md`)
- Numerical (`int`/`float`): `SimpleImputer(strategy="median", add_indicator=True)` fit **only on `train`**.
- Boolean (`boolean`): `SimpleImputer(strategy="most_frequent", add_indicator=True)` fit **only on `train`**.
- Preprocessors saved to `config_a/preprocessor.joblib` and `config_b/preprocessor.joblib`.
- Verified `0` `NaN` values remain in `train.csv`, `validation.csv`, and `test.csv` for both configurations.

## 7. Android Version Imbalance & Unresolved Risks (`android_version_distribution_by_split.csv`)
- **Verified:** Android-version imbalance remains across splits (e.g., `Android12`: `69.68%` train / `62.50%` val / `71.23%` test malware; `Android16`: `8.06%` train / `8.82%` val / `6.06%` test malware).
- **Unresolved Risk:** Models trained on Configuration A may exploit `target_sdk_version`/`min_sdk_version` as OS-age shortcuts; Task 5 must compare Configuration A vs Configuration B and report per-Android-version performance.

