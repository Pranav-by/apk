# Android Static Malware Detection — Project Report

**Project root:** `/media/pranav/HP P900/apks`
**Scope:** Static APK analysis only (no APK is ever installed or executed).
**Tools:** Python 3.12.3, Androguard 4.1.4, pandas, scikit-learn.
**Full older log (every detail, unedited):** `documentation/report_full_log_backup.md`

---

## 1. Project at a Glance

| Item | Value |
|---|---|
| Benign APKs (`b/`) | 1,041 |
| Malware APKs (`m/`) | 828 |
| Total unique APKs | 1,869 (all SHA-256 hashes unique, no duplicates) |
| Android versions | 12, 12L, 13, 14, 15, 16 |
| Reference dataset | CCCS-CIC-AndMal-2020 (in `datasets/`, untouched) |
| Final extraction result | 1,859 ok, 4 partial, 6 failed |
| Extracted features | 88 (69 in main CSV + 19 in raw CSV) in 13 groups |
| ML training done? | **No** (not started) |

**Android-version imbalance (important for later ML):**

| Version | Benign | Malware |
|---|---:|---:|
| Android12 | 153 | 336 |
| Android12L | 174 | 127 |
| Android13 | 178 | 217 |
| Android14 | 173 | 73 |
| Android15 | 186 | 60 |
| Android16 | 177 | 15 |

---

## 2. Task Timeline (Short Summary)

| Task | What was done | Result |
|---|---|---|
| 1 | Inspected project, counted APKs, inspected CIC CSVs | 1,869 APKs; CIC static CSVs are headerless |
| 2A | Investigated meaning of CIC's 9,503 columns; SHA-256 duplicate check of CIC folders | No feature-name mapping exists locally; duplicate CIC folders are byte-identical |
| 2B | Mapped CIC's 14 documented groups to Androguard APIs | All 14 reproducible (some with counting conventions) |
| 3 | Designed feature schema (tiers, CSV layouts, leakage rules) | Approved |
| 4A | Designed project architecture and DEX strategy | Approved |
| 4B | Built inventory and duplicate audit | 1,869 APKs, 0 duplicates |
| 4C | Built and validated lightweight DEX parser | 6/6 samples match Androguard |
| 4D | Built extractors, aggregator, validator, ML builder, tests | 15/15 tests pass |
| 4E | 30-APK pilot | 28 ok, 2 timeouts |
| 4F | Full extraction, deadlock fix, recovery, finalization | 1,859 ok, 4 partial, 6 failed |
| 4G | Feature inventory and CIC comparison | See Section 5 and 6 |

---

## 3. CIC AndMal-2020 Reference Data (Task 1, 2A, 2B)

**Location:** `datasets/CCCS-CIC-AndMal-2020/` (96 files: 95 CSV + 1 text file).

| Part | Files | Rows | Columns |
|---|---:|---:|---:|
| Static benign (`Ben0`–`Ben4`) | 5 | 162,181 | 9,504 |
| Static malicious (14 category CSVs) | 14 | 195,624 | 9,504 |
| Dynamic CSVs (out of scope) | 29 | about 53,000 | 144–145 |

**What the 9,504 static columns are (verified from data):**
- Column 0: sample hash (SHA-256 in benign files, MD5 in malicious files).
- Columns 1–12: integer count features.
- Columns 13–9503: sparse binary (0/1) indicators.
- No header and no feature-name file exists locally. An exact mapping of columns to feature names is **unverified**.

**Duplicate CIC folders:** `static/`, `dynamic/` copies are byte-identical to the main folders (SHA-256 match: 5/5, 14/14, 28/28). Nothing was deleted.

**Official CIC documents 14 static groups:** Package Name, Activities, Services, Receivers/Providers, Intent Actions, Intent Categories, Permissions, Meta-Data, System Features, Number of Icons, Pictures, Videos, Audio Files, Application Size. All 14 can be reproduced with Androguard.

---

## 4. Pipeline Design and Validation (Task 3, 4A–4E)

### 4.1 Code structure
- `src/inventory.py` — APK discovery, streaming SHA-256, duplicate audit.
- `src/extractors/` — 8 independent extractors: metadata, manifest, media, DEX structure, API references, network indicators, native/embedded, certificate.
- `src/aggregator.py` — runs extractors per APK with per-module error isolation and process timeout.
- `src/run_full.py`, `src/recover_timeouts.py`, `src/finalize_full.py` — full run, recovery, final assembly.
- `src/validator.py`, `src/ml_builder.py` — validation and ML-safe dataset builder.
- `tests/` — 20 tests, all passing.

### 4.2 Key design rules
- A failure in one extractor never stops the others.
- Failed extraction gives **NaN, never 0**.
- Unsigned APK is not a certificate failure (status `unsigned`).
- Static API and URL references are **not** proof of runtime behavior.
- Identifiers and SDK/OS fields are excluded from ML features.
- Vocabulary encoding must be fitted on training data only.

### 4.3 Lightweight DEX parser (Task 4C)
Custom binary parser, validated against Androguard `DEX()` on 6 APKs (benign and malware, small and large, single and multi-DEX): **0 mismatches** in DEX files, classes, method IDs, strings.

Defined methods (`direct + virtual` in class data) are counted separately from method IDs (all referenced methods).

| Sample | APK | Custom time | Androguard time | Custom peak RAM | Androguard peak RAM |
|---|---:|---:|---:|---:|---:|
| small single benign | 1.06 MB | 0.53 s | 1.13 s | 2.5 MB | 18.2 MB |
| large multi benign | 95.1 MB | 15.8 s | 49.9 s | 56.6 MB | 500.9 MB |
| large multi malware | 105.3 MB | 17.7 s | 75.2 s | 66.8 MB | 538.6 MB |

(Times include string-table decoding. Single-APK measurements, not guaranteed batch speeds.)

### 4.4 Pilot (Task 4E, 30 APKs: 15 benign + 15 malware, all 6 Android versions)
- 28 ok, 2 timeouts (265 MB benign, 339 MB malware).
- Validator 7/7 passed, 0 JSON errors, no identifier leakage in ML output, spot-checks matched.
- The 2 timeouts were later most likely caused by the deadlock described below (not separately re-verified).

---

## 5. Full Extraction (Task 4F)

### 5.1 What happened
1. **Initial run (1,869 APKs):** 1,776 ok, 84 timeout, 6 failed, 3 partial.
2. **Retry pass:** 32 retries all timed out again at 420 s (stopped by us).
3. **Diagnosis (one 17 MB APK):** extraction takes **0.8 s** when run directly. APK parsing, manifest, resources, DEX, media, certificate were all fast. So the APK was not slow.
4. **Root cause (confirmed):** `multiprocessing.Queue` uses a ~64 KB pipe. Results larger than that blocked the child process while the parent waited for it to exit, so both waited until the timeout.
5. **Fix:** workers now write results to a temporary file, then atomically rename it. The parent reads it after the worker exits. Large-payload tests (150 KB and 1.5 MB) pass without deadlock.
6. **Recovery:** the 84 timed-out APKs were re-run in 82.5 s: 83 ok, 1 partial, 0 timeouts.

### 5.2 Final coverage

| Status | Total | Benign | Malware |
|---|---:|---:|---:|
| ok | 1,859 | 1,034 | 825 |
| partial | 4 | 1 | 3 |
| failed | 6 | 6 | 0 |
| **Total** | **1,869** | **1,041** | **828** |

| Extractor | Succeeded (of 1,869) |
|---|---:|
| Manifest | 1,863 |
| DEX | 1,862 |
| Certificate | 1,860 |
| Media | 1,863 |
| Native/embedded | 1,863 |

### 5.3 Remaining problem APKs (not retried: causes are file-level)

| Type | APKs | Cause | Effect |
|---|---|---|---|
| Failed (6, all benign) | `65bd557b3abd33a2`, `6e132a278d020641`, `d3a68c178f821939`, `e616cd2eaa720dbf`, `ebaf6a9bcd6d751a`, `f30a89d3bb045e4a` | Corrupt/truncated ZIP (`EOCD signature not found` / `BadZipFile`); sizes are exact MiB multiples | All features NaN |
| Partial, certificate (3) | `7effe28b4ff8674a` (benign), `c8bfa6288d3486d2` (malware), `31d5268e3b8b1afb` (malware) | X.509 name contains replacement character (`asn1crypto` error) | Certificate fields NaN, rest valid |
| Partial, DEX (1) | `a82f7ea7e0780065` (malware) | Invalid DEX magic (all zero bytes) | DEX/API/network fields NaN, rest valid |

### 5.4 Validation
- Validator: **7/7 checks passed** (row parity, unique IDs, SHA-256 match, required columns, labels, NaN-on-failure for manifest and DEX).
- 1,869 unique sample IDs and SHA-256 hashes; 1,041 benign + 828 malware.
- Schema matches `feature_dictionary.csv` (83/83); raw JSON fields: 0 parse errors.
- Independent spot-checks on 4 APKs (2 recovered, 2 normal; benign and malware): package, activity count, DEX count, ZIP entry count all matched.
- Original successful records unchanged; original checkpoints preserved.

### 5.5 Output files (`outputs/full/`)
`android_static_features.csv` (1,869 x 83), `android_static_raw_features.csv` (1,869 x 22), `extraction_status.csv`, `extraction_errors.csv`, `validation_report.csv`, `extraction_summary.txt`, plus `checkpoints/` (kept for audit).

---

## 6. Extracted Features (Task 4G)

### 6.1 How the numbers add up

| Item | Count |
|---|---:|
| Main CSV columns | 83 |
| of which pipeline/status/label columns (not features) | 14 |
| of which extracted features | **69** |
| Raw CSV columns | 22 |
| of which ID/label keys (not features) | 3 |
| of which extracted raw features | **19** |
| **Total extracted features (69 + 19)** | **88** |

The raw columns are the detailed token lists behind the counts (for example `raw_permissions` is the list behind `num_permissions`).

The 14 non-feature columns: `sample_id`, `duplicate_group`, `apk_filename`, `relative_apk_path`, `sha256`, `label`, `android_version`, `extraction_status`, `manifest_parse_ok`, `dex_parse_ok`, `cert_parse_ok`, `media_parse_ok`, `native_parse_ok`, `total_extract_s`.

Of the 69 main-CSV features: 63 are model candidates, 4 are audit-only (`min_sdk_version`, `target_sdk_version`, `version_code`, `cert_status`), 2 are identifiers (`package_name`, `version_name`).

### 6.2 The 13 feature groups

| # | Feature Group | Count | Features |
|---:|---|---:|---|
| 1 | Package & Application Size | 2 | `package_name`, `apk_size_bytes` |
| 2 | Android Manifest Components | 8 | `num_activities`, `num_services`, `num_receivers`, `num_providers`, `raw_activities`, `raw_services`, `raw_receivers`, `raw_providers` |
| 3 | Intent Actions & Categories | 4 | `num_intent_actions`, `num_intent_categories`, `raw_intent_actions`, `raw_intent_categories` |
| 4 | Permissions | 5 | `num_permissions`, `num_dangerous_permissions`, `num_declared_permissions`, `raw_permissions`, `raw_declared_permissions` |
| 5 | Manifest Meta-Data & System Features | 4 | `num_metadata`, `num_system_features`, `raw_metadata_names`, `raw_system_features` |
| 6 | Application Resources & Media | 4 | `num_icons`, `num_pictures`, `num_videos`, `num_audio_files` |
| 7 | DEX & Code Structure | 8 | `num_dex_files`, `total_dex_size_bytes`, `dex_to_apk_size_ratio`, `num_classes`, `num_defined_methods`, `num_method_ids`, `num_strings`, `avg_methods_per_class` |
| 8 | Static API References | 15 | `api_ref_sms_count`, `api_ref_telephony_count`, `api_ref_contacts_count`, `api_ref_location_count`, `api_ref_camera_audio_count`, `api_ref_network_count`, `api_ref_file_io_count`, `api_ref_reflection_count`, `api_ref_dyn_load_count`, `api_ref_exec_count`, `api_ref_accessibility_count`, `api_ref_crypto_count`, `api_ref_webview_count`, `num_external_method_refs`, `raw_api_references` |
| 9 | Manifest Security Configuration | 10 | `num_exported_activities_explicit`, `num_exported_services_explicit`, `num_exported_receivers_explicit`, `num_exported_providers_explicit`, `is_debuggable`, `allow_backup_explicit`, `uses_cleartext_traffic_explicit`, `num_component_permissions`, `min_sdk_version`, `target_sdk_version` |
| 10 | Native Libraries & Embedded Files | 7 | `num_native_libs`, `num_embedded_dex`, `num_embedded_jar_apk`, `num_assets_files`, `num_total_zip_files`, `native_abis`, `raw_native_libs` |
| 11 | Static Network Indicators | 7 | `num_static_urls`, `num_http_urls`, `num_https_urls`, `num_static_ipv4`, `raw_urls`, `raw_domains`, `raw_ips` |
| 12 | Obfuscation Heuristics | 1 | `pct_short_class_names` |
| 13 | APK & Certificate Metadata | 13 | `is_signed`, `signed_v1`, `signed_v2`, `signed_v3`, `num_certificates`, `cert_validity_days`, `cert_is_self_issued`, `cert_status`, `version_code`, `version_name`, `raw_cert_sha256`, `raw_cert_issuer`, `raw_cert_subject` |
| | **Total** | **88** | |

Notes:
- "Explicit" in names means we record only what the manifest explicitly declares, not Android's default behavior.
- API and URL counts are static references in code, **not** proof the app ran them or connected anywhere.
- Certificate fields show parsed metadata, **not** signature verification.

### 6.3 What Each Feature Group Means

| # | Feature Group | What it captures (plain language) | Where it comes from |
|---:|---|---|---|
| 1 | Package & Application Size | The app's identifier name and how big the APK file is | Manifest, file size |
| 2 | Android Manifest Components | How many screens (activities), background tasks (services), broadcast listeners (receivers) and data providers the app declares, plus their names | `AndroidManifest.xml` |
| 3 | Intent Actions & Categories | What system events or requests the app says it can respond to (for example, boot completed, launcher) | Manifest intent filters |
| 4 | Permissions | What the app asks the user/system to allow (SMS, camera, location, etc.), how many are dangerous, and any custom permissions it defines | Manifest |
| 5 | Manifest Meta-Data & System Features | Extra key-value settings the app declares, and hardware/software features it requires | Manifest |
| 6 | Application Resources & Media | Number of icons, pictures, videos and audio files packed inside the APK | APK ZIP file list |
| 7 | DEX & Code Structure | Size and complexity of the compiled code: DEX files, classes, methods, strings | DEX files |
| 8 | Static API References | How often the code refers to sensitive Android APIs (SMS, telephony, location, reflection, dynamic code loading, process execution, accessibility, crypto, WebView, etc.) | DEX method references |
| 9 | Manifest Security Configuration | Exposed components, debuggable flag, backup and cleartext-traffic settings, component-level permissions, SDK versions | Manifest |
| 10 | Native Libraries & Embedded Files | Native `.so` libraries and their CPU types, embedded DEX/JAR/APK files, asset and total file counts | APK ZIP file list |
| 11 | Static Network Indicators | URLs, domains and IP addresses written inside the code | DEX strings |
| 12 | Obfuscation Heuristics | Share of classes with very short names (a sign of code renaming) | DEX class names |
| 13 | APK & Certificate Metadata | Whether and how the APK is signed (v1/v2/v3), certificate details, version info | Signing block, manifest |

"Static" means all values come from reading the file only. Nothing was run.

---

## 7. Comparison With CIC (Group Level Only)

### 7.1 The 14 CIC groups vs ours

| # | CIC Group | Our Group | Our Features | Coverage |
|---:|---|---:|---|---|
| 1 | Package Name | 1 | `package_name` | Direct |
| 2 | Activities | 2 | `num_activities`, `raw_activities` | Direct |
| 3 | Services | 2 | `num_services`, `raw_services` | Direct |
| 4 | Receivers/Providers | 2 | `num_receivers`, `num_providers`, `raw_receivers`, `raw_providers` | Direct |
| 5 | Intent Actions | 3 | `num_intent_actions`, `raw_intent_actions` | Direct |
| 6 | Intent Categories | 3 | `num_intent_categories`, `raw_intent_categories` | Direct |
| 7 | Permissions | 4 | `num_permissions`, `num_dangerous_permissions`, `num_declared_permissions`, `raw_permissions`, `raw_declared_permissions` | Direct |
| 8 | Meta-Data | 5 | `num_metadata`, `raw_metadata_names` | Partial (keys only; values not resolved) |
| 9 | System Features | 5 | `num_system_features`, `raw_system_features` | Direct |
| 10 | Number of Icons | 6 | `num_icons` | Partial (our own path rules) |
| 11 | Number of Pictures | 6 | `num_pictures` | Partial (our own extension rules) |
| 12 | Number of Videos | 6 | `num_videos` | Partial (extension-based) |
| 13 | Number of Audio Files | 6 | `num_audio_files` | Partial (extension-based) |
| 14 | Application Size | 1 | `apk_size_bytes` | Direct (compressed APK bytes) |

**Tally:** 9 Direct, 5 Partial, 0 Related, 0 Not covered, 0 Unverified.

"Partial" means we extract the same kind of information, but CIC's exact counting method (it used `apktool`) is not documented, so counts may differ.

### 7.2 Same as CIC vs extra

| Category | Our groups | Features |
|---|---|---:|
| **Same as CIC** | Groups 1–6 (Package/Size, Components, Intents, Permissions, Meta-Data/System Features, Resources/Media) | 27 |
| **Extra (not in CIC's 14)** | Groups 7–13 (DEX, API References, Manifest Security, Native/Embedded, Network Indicators, Obfuscation, Certificate) | 61 |
| **Total** | 13 groups | **88** |

### 7.2b Group count: CIC vs ours

| | CIC | Ours |
|---|---:|---:|
| Documented feature groups | 14 | 13 |
| Groups matching CIC | 14 | 6 (they cover all 14 CIC groups) |
| Extra groups beyond CIC | 0 | 7 |

- CIC has more groups only because it lists some items separately (for example Icons, Pictures, Videos and Audio are 4 CIC groups, but one group of ours).
- If we split ours the same way as CIC, we would have 14 matching + 7 extra = **21 groups** against CIC's 14.
- We cover every CIC group; CIC has no group that we lack.
- Group count and feature count are different measures: we extract 88 named features, while CIC has 9,503 unnamed columns, so those two numbers are not comparable.

### 7.3 Why the extra groups may help
- **DEX structure:** code size and complexity.
- **API references:** sensitive capabilities referenced in code (SMS, reflection, dynamic loading, accessibility, process execution).
- **Manifest security:** exposed components, debuggable, backup, cleartext flags.
- **Native/embedded:** hidden native libraries or payload files.
- **Network indicators:** URLs and IPs embedded in code.
- **Obfuscation:** short class names (also common in benign apps).
- **Certificate:** signing scheme and certificate properties.

### 7.4 Limits of this comparison
- CIC static CSVs have **9,504 columns** (1 hash + 9,503 features) but CIC documents only **14 groups**.
- There is no verified mapping of the 9,503 columns to feature names, so a column-by-column comparison is **not justified**.
- Our 88 features and CIC's 9,503 columns are **not directly comparable numbers**.
- We do **not** claim to reproduce CIC's 9,503 columns.

---

## 8. Known Issues and Next Steps

**Known issues**
1. `total_extract_s` is audit-only but is missing from `ML_EXCLUDED_COLUMNS` in `src/config.py`. Add it before ML so exactly 63 scalar features are used.
2. 10 APKs have NaN fields (6 failed, 4 partial); handle NaN inside the training pipeline.
3. Malware is concentrated in Android12/13 (see Section 1); evaluate per Android version to avoid learning OS-version shortcuts.
4. Icon/picture/video/audio counts use our own rules and may differ from CIC.
5. Pilot-stage timeouts were attributed to the deadlock but not individually re-verified.

**Suggested next steps (not started)**
1. Fix `ML_EXCLUDED_COLUMNS` and build the ML feature file.
2. Define a leakage-safe split (group by package/certificate, check Android-version effects).
3. Fit vocabularies (permissions, intents, APIs) on training data only.
4. Train and evaluate baseline models.
</Content>
</invoke>

---

## 9. Feature Quality Audit Summary (Task 4G Audit)

Full audit outputs and plots are saved in `task_4G_feature_quality_audit/` (generated by `src/audit_feature_quality.py`, read-only on all datasets):
- **Integrity:** 11/11 checks passed (`1,869 × 83` master, `1,869 × 22` raw, `83/83` dictionary coverage, `0` duplicate IDs).
- **Critical findings before ML:**
  1. Add `total_extract_s` to `ML_EXCLUDED_COLUMNS` in `src/config.py` (so exactly `63` scalar features enter modeling).
  2. Keep `target_sdk_version` (`r = -0.4197`) and `min_sdk_version` (`r = -0.3020`) excluded from baseline ML—they are Android 12–16 sampling-skew proxies.
  3. Use `StratifiedGroupKFold` on `package_name` (`4` repeated packages) and audit `raw_cert_sha256` clusters (`31` repeated, `7` cross-class).
  4. Impute `NaN`s and fit raw token vocabularies strictly inside training folds.
- **Warnings:** `is_signed` and `signed_v2` are constant (`100% True`, `0` variance); `88` feature pairs have Spearman `|r| >= 0.80`; `raw_ips` matches OID prefixes like `1.3.6.1`; `pct_short_class_names` is stored as `0.0–1.0` fraction.

---

## 10. Leakage-Resistant ML Dataset Construction (Task 4H)

Generated reproducible, leakage-resistant train/validation/test datasets under `task_4H_ml_dataset_construction/` (`prepare_ml_dataset.py`, seed `42`, no ML models trained):
- **Samples:** `1,863` usable APKs (`1,035` benign, `828` malware); `6` completely failed corrupt-ZIP benign APKs excluded and logged in `excluded_samples.csv`.
- **Connected-Component Grouping:** `1,808` connected groups across `sha256`, `duplicate_group`, `package_name`, and `raw_cert_sha256` (`31` multi-sample groups, `7` cross-class).
- **Splits (`StratifiedGroupKFold`, 20-fold):** Train `1,306` (`70.10%`, `44.41%` malware), Validation `279` (`14.98%`, `44.44%` malware), Test `278` (`14.92%`, `44.60%` malware).
- **Leakage Verification:** **18/18 checks `PASS`** (`0` overlap across all split pairs for `sample_id`, `sha256`, `duplicate_group`, `package_name`, `raw_cert_sha256`, and `connected_group_id`).
- **Two Configurations:**
  - `config_a/` (Standard Structured, `65 → 101` features with missingness indicators)
  - `config_b/` (SDK-Excluded, `63 → 99` features, excluding `min_sdk_version` & `target_sdk_version`)
- **Imputation:** Median/mode + missingness indicators fit strictly on `train` (`0` `NaN`s in output CSVs).

---

## 11. Baseline ML Experiments (Task 5)

Ran all 6 baseline models (`Logistic Regression`, `Decision Tree`, `Random Forest`, `HistGradientBoosting`, `XGBoost 3.4.1`, `LightGBM 4.7.0`) + `SHAP 0.54.1` on Task 4H Config A (`101` preprocessed features) and Config B (`99` preprocessed features, SDK-excluded) under `task_5_baseline_ml_experiments/`:
- **Results (Test Set, `n=278`):**
  - **Config A (with SDKs):** Best Val F1 = `XGBoost` (`0.6891` Val F1, `0.6862` Test F1, `0.7954` ROC-AUC); highest Test ROC-AUC = `LightGBM` (`0.8027`, Test F1 `0.6805`); highest Test F1/Recall = `Logistic Regression` (`0.7101` F1, `0.7903` Recall, `0.7922` ROC-AUC).
  - **Config B (SDK-excluded):** Best Val F1 = `LightGBM` (`0.6667` Val F1, `0.6303` Test F1, `0.7553` ROC-AUC); highest Test ROC-AUC = `Random Forest` (`0.7810`, Test F1 `0.6360`); highest Test F1/Recall = `Logistic Regression` (`0.6543` F1, `0.7097` Recall, `0.7546` ROC-AUC).
- **SHAP & Error Insights:** SHAP confirms `target_sdk_version` (`0.6568` mean |SHAP|) dominates Config A (>2× any other feature), whereas Config B relies on genuine static signals (`api_ref_telephony_count`, `apk_size_bytes`, `signed_v1`, `num_declared_permissions`, `api_ref_accessibility_count`, `api_ref_network_count`). Malware recall drops on `Android14`–`Android16` where test malware counts are small (`11`, `6`, `2`).

---

## 12. Complete Model Evaluation & Confusion Matrices (Task 5B, `threshold=0.5`)

Evaluated all 12 saved Task 5 models (`6` models × `2` configs) on Task 4H preprocessed splits (`task_5B_complete_model_evaluation/`):

### Config A (`101` preprocessed features, Test `n=278`: `154` Benign / `124` Malware)
| Model | Val F1 | Test Acc | Prec | Mal Recall | Ben Recall | F1 | Macro F1 | Wtd F1 | ROC-AUC | PR-AUC | MCC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.6048 | 0.7122 | 0.6447 | 0.7903 | 0.6494 | 0.7101 | 0.7122 | 0.7123 | 0.7922 | 0.7308 | 0.4390 | 100 | 54 | 26 | 98 |
| Decision Tree | 0.6393 | 0.7086 | 0.6693 | 0.6855 | 0.7273 | 0.6773 | 0.7059 | 0.7087 | 0.7571 | 0.6600 | 0.4119 | 112 | 42 | 39 | 85 |
| Random Forest | 0.6441 | 0.7086 | 0.6748 | 0.6694 | 0.7403 | 0.6721 | 0.7045 | 0.7078 | 0.8017 | 0.7741 | 0.4099 | 114 | 40 | 41 | 83 |
| HistGradientBoosting | 0.5913 | 0.7194 | 0.6983 | 0.6532 | 0.7727 | 0.6750 | 0.7133 | 0.7172 | 0.7903 | 0.7426 | 0.4294 | 119 | 35 | 43 | 81 |
| XGBoost | 0.6891 | 0.7302 | 0.7130 | 0.6613 | 0.7857 | 0.6862 | 0.7243 | 0.7281 | 0.7954 | 0.7519 | 0.4512 | 121 | 33 | 42 | 82 |
| LightGBM | 0.6611 | 0.7230 | 0.7009 | 0.6613 | 0.7727 | 0.6805 | 0.7172 | 0.7210 | 0.8027 | 0.7698 | 0.4370 | 119 | 35 | 42 | 82 |

### Config B (`99` preprocessed features, SDK-excluded, Test `n=278`: `154` Benign / `124` Malware)
| Model | Val F1 | Test Acc | Prec | Mal Recall | Ben Recall | F1 | Macro F1 | Wtd F1 | ROC-AUC | PR-AUC | MCC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.5975 | 0.6655 | 0.6069 | 0.7097 | 0.6299 | 0.6543 | 0.6648 | 0.6659 | 0.7546 | 0.6837 | 0.3379 | 97 | 57 | 36 | 88 |
| Decision Tree | 0.6142 | 0.6115 | 0.5533 | 0.6694 | 0.5649 | 0.6058 | 0.6114 | 0.6119 | 0.6952 | 0.6205 | 0.2337 | 87 | 67 | 41 | 83 |
| Random Forest | 0.6581 | 0.6871 | 0.6609 | 0.6129 | 0.7468 | 0.6360 | 0.6812 | 0.6858 | 0.7810 | 0.7632 | 0.3630 | 115 | 39 | 48 | 76 |
| HistGradientBoosting | 0.6161 | 0.6906 | 0.6696 | 0.6048 | 0.7597 | 0.6356 | 0.6838 | 0.6886 | 0.7414 | 0.7011 | 0.3695 | 117 | 37 | 49 | 75 |
| XGBoost | 0.6638 | 0.6655 | 0.6183 | 0.6532 | 0.6753 | 0.6353 | 0.6631 | 0.6659 | 0.7657 | 0.7396 | 0.3272 | 104 | 50 | 43 | 81 |
| LightGBM | 0.6667 | 0.6835 | 0.6579 | 0.6048 | 0.7468 | 0.6303 | 0.6772 | 0.6819 | 0.7553 | 0.7279 | 0.3553 | 115 | 39 | 49 | 75 |

---

## 13. Advanced Feature Engineering & Improvement Experiments (Task 6B)

Implemented train-only raw token engineering (`584` multi-hot/TF-IDF features from `raw_permissions`, `raw_intent_actions`, `raw_receivers`, `raw_api_references`, `raw_domains`, `raw_native_libs`), `6` derived ratio features, stronger tree regularization, and validation-only threshold tuning (`task_6B_performance_improvement/`):
- **Config B (SDK-excluded) Improvements on Test (`n=278`):**
  - Test Accuracy: `0.6906` (baseline) → **`0.7194`** (`HistGradientBoosting Struct+Ratios+Raw`, `thr=0.50`).
  - Test ROC-AUC: `0.7810` (baseline) → **`0.7949`** (`HistGradientBoosting Struct+Ratios+Raw`).
  - Test Malware F1: `0.6543` (baseline) → **`0.7007`** (`Logistic Regression Top150Raw`, `thr=0.50`) and **`0.7093`** (`Random Forest Struct+Ratios+Raw`, `thr=0.35`, Malware Recall **`0.8952`**, `13` FN vs `36–49` baseline).
- **Config A Improvements on Test:** Highest Test ROC-AUC **`0.8103`** (`HistGradientBoosting Struct+Ratios+Raw`); highest Test F1 **`0.7171`** (`XGBoost Struct+Ratios+Raw`, `thr=0.35`, Malware Recall **`0.8790`**, `15` FN).
- **Raw Only (Zero SDKs, Zero Scalar Counts):** `HistGradientBoosting` (`thr=0.50`) achieved `0.7230` Acc and `0.8028` ROC-AUC, confirming that raw token identities carry the primary static signal.

---

## 14. Final Model Selection, Ablation & 1,863-APK Predictions (Task 6C)

Completed feature ablation (`Exp A` Structured Only, `Exp B` Raw Only, `Exp C` Config B Struct+Ratios+Raw, `Exp D` Config A Struct+Ratios+Raw) and generated leakage-free predictions for all `1,863` usable APKs in `final_ml_predictions/`:
- **Validation-Locked Selection:** `Exp A: Config B Structured Only` (`LightGBM`, `thr=0.325`, `Val F1=0.7123`, `Val ROC-AUC=0.7947`).
- **Untouched Test Performance (`n=278`):** `Accuracy=0.6619`, `Malware Precision=0.5904`, `Malware Recall=0.7903`, `Malware F1=0.6759`, `ROC-AUC=0.7709` (`TP=98`, `TN=86`, `FP=68`, `FN=26`). Retrospectively on test, `Exp C: Config B Struct+Ratios+Raw` (`LightGBM`, `thr=0.300`) reached `F1=0.6954` and `ROC-AUC=0.7798`.
- **All-1,863 Prediction Coverage (`final_ml_predictions_all_1863.csv`):** `1,306` genuine 5-fold `StratifiedGroupKFold` OOF train (`Acc=0.6409`, `F1=0.6609`), `279` validation, `278` test (`10/10` integrity checks passed).

---

## 15. Task 7 — Semantic Evidence-Based LLM Classification, Ensemble Voting & Disagreement Analysis

### 15.1 Experiment Scope & Models
- Evaluated **Qwen 2.5 3B** (`260/278` valid), **Llama 3.1 8B** (`276/278` valid), and **Mistral Small 24B 4-bit** (`242/278` strict JSON after retry87; `277/278` after truncated-JSON recovery) on the exact **278** untouched ML test APKs using leakage-free static semantic evidence (`semantic_evidence.jsonl`, `0` leakage violations).
- Compared against Locked Task 6C **LightGBM** (`Config B Structured Only`, `thr=0.325`): **66.19%** accuracy, **59.04%** precision, **79.03%** recall, **0.6759** F1, **0.7709** ROC-AUC.

### 15.2 Ensemble Voting & Over-Reaction Findings
```
                                              model  subset   n  accuracy  precision  malware_recall  f1_score  roc_auc  pr_auc  tn  fp  fn  tp
                 ML: LightGBM (Config B, thr=0.325) All 278 278    0.6619     0.5904          0.7903    0.6759   0.7709  0.7452  86  68  26  98
       LLM Jury: Majority Vote (Qwen+Llama+Mistral) All 278 278    0.5180     0.4709          0.6532    0.5473   0.5357  0.4662  63  91  43  81
                 LLM Jury: Mean Probability >= 0.50 All 278 278    0.5180     0.4709          0.6532    0.5473   0.5357  0.4662  63  91  43  81
Hybrid: ML + (Qwen/Mistral on borderline 0.25-0.45) All 278 278    0.6691     0.5964          0.7984    0.6828   0.7709  0.7452  87  67  25  99
   LLM Jury (No-Llama): Mean(Qwen, Mistral) >= 0.50 All 278 278    0.5216     0.4667          0.5081    0.4865   0.5357  0.4665  82  72  61  63
```

```
                         model  valid_n  false_positives_on_benign  benign_false_alarm_rate_pct  fp_citing_standard_apis_or_perms  false_negatives_on_malware  malware_miss_rate_pct
                   Qwen 2.5 3B      260                         71                        49.31                                69                          55                  47.41
                  Llama 3.1 8B      276                        149                        97.39                               149                           4                   3.25
Mistral Small 24B (Merged+Rec)      277                         38                        24.68                                35                          84                  68.29
```

- **Key Takeaway (Layman Terms):** Individual zero-shot LLMs struggle with calibration — *Llama 3.1 8B* over-reacts to normal SDK APIs (`149 FP`), *Mistral 24B* is much calmer (`38 FP`) but conservative (`31.71%` recall), and *Qwen 2.5 3B* sits near chance (`0.5219` ROC-AUC). Combining them via **Majority Vote / Mean-Probability Jury** reduces single-model over-reaction, and LLMs still beat ML on **26–54** individual APKs where contextual API/permission reading helped, but trained **LightGBM** remains stronger overall.
- Full deliverables in `task_7_llm_classification/`, including `layman_ml_vs_llm_disagreements.md` and `task_7_final_research_report.md`.

### 15.3 Grounded Disagreement Breakdown & What It Suggests
- **Disagreement Counts (`n=278`):**
  - **ML vs. LLM Majority Vote Jury:** **124** disagreements (**154** agreements).
  - **ML vs. at least one individual LLM:** **241** APKs (`layman_ml_vs_llm_disagreements.md`).
  - **Pairwise disagreements:** ML vs. Qwen **134/260** (`ML right: 84`, `Qwen right: 50`); ML vs. Llama **112/276** (`ML right: 86`, `Llama right: 26`); ML vs. Mistral-24B **136/277** (`ML right: 82`, `Mistral right: 54`); Qwen vs. Llama **118/258**.
- **Grounded Outcome on the 124 ML vs. LLM Jury Disagreements:**
  - **ML RIGHT & LLM Jury WRONG: `82` (`66.1%`)** — `51` actual Benign (Jury false alarms) + `31` actual Malware (Jury misses).
  - **LLM Jury RIGHT & ML WRONG: `42` (`33.9%`)** — `28` actual Benign (ML false alarms cleared by Jury) + `14` actual Malware (ML misses caught by Jury).
- **What This Suggests:**
  1. **Classical ML is the right primary classifier** for static APK features because supervised training on 1,306 apps calibrates numerical thresholds (`~2:1` win rate over the LLM Jury on disagreements).
  2. **Zero-shot LLMs should not replace ML**, because without dataset-specific calibration they either over-react to ubiquitous SDK APIs (`WebView`, `Reflection`, `HttpURLConnection`) or miss obfuscated malware.
  3. **Complementary value exists in a selective hybrid / triage role:** Because the LLM Jury rescued **42** ML errors (clearing **28** benign false alarms and catching **14** missed malware APKs), using LLMs as a **second-opinion analyst on borderline ML scores** (e.g., `0.25–0.45`) or for human-readable triage explanations is the most promising path forward (consistent with the exploratory Hybrid reaching `0.6828` F1 vs. `0.6759` ML-only).
