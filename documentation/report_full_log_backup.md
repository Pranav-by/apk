# Android Malware Detection Research Project — Technical Report

> **Project Root:** `/media/pranav/HP P900/apks`  
> **Scope:** Static-feature-only Android malware detection using CCCS-CIC-AndMal-2020 and local benign (`b/`) and malware (`m/`) APK collections.  
> **Last Updated:** 2026-12-02

---

## Task 1: Project Reconnaissance (Read-Only)

### 1.1 Actions Performed & Methods Used
- Inspected the project root directory (`/media/pranav/HP P900/apks`) and subdirectories (`b/`, `m/`, `datasets/CCCS-CIC-AndMal-2020/`).
- Checked the installed Python runtime (`/usr/bin/python3`, Python `3.12.3`) and tested imports/versions for data science, ML, Excel, testing, and Android static analysis packages.
- Walked `b/` and `m/` to count all files by extension, inspect subdirectory breakdowns, check file sizes, detect 0-byte files, and check for duplicate/overlapping/suspicious filenames.
- Walked `datasets/CCCS-CIC-AndMal-2020/` to inventory all files, formats, byte sizes, line counts, column counts, column names/headers, and data types (using `pandas.read_csv` on sample rows and `wc -l` for line counts).
- Verified whether mirrored directories in `datasets/CCCS-CIC-AndMal-2020/` were identical via filename, byte size, and inode comparisons.
- Searched the repository (excluding `.git/` and `.agents/`) for existing `.py`, `.ipynb`, `.md`, `.txt`, `.json`, `.yml`, `.yaml`, `.toml`, `.xlsx`, and `.xls` files.

---

### 1.2 Project Directory Overview

| Entry | Type | Notes |
|---|---|---|
| `b/` | Directory | Benign APKs grouped by Android version (`Android12`–`Android16`) |
| `m/` | Directory | Malware APKs grouped by Android version (`Android12`–`Android16`) |
| `datasets/CCCS-CIC-AndMal-2020/` | Directory | CIC AndMal-2020 CSVs and metadata |
| `.agents/` | Directory | Agent skills (includes Gravitas skill) |
| `.git/` | Directory | Git repository metadata |
| `.gitignore` | File | Empty (0 bytes) |
| `skills-lock.json` | File | Skill lockfile (270 bytes) |

- **Existing scripts/notebooks/docs:** None found in `/media/pranav/HP P900/apks` (no `.py`, `.ipynb`, `.md`, `.txt`, `requirements.txt`, `pyproject.toml`, `.xlsx`, or `.xls` files).

---

### 1.3 CIC Dataset Inventory (`datasets/CCCS-CIC-AndMal-2020/`)

- **Total files:** `96` (`95` `.csv` files + `1` extensionless text file `countofSamplesinEachMalwareCategoryBeforeAndAfterReboot`, 620 bytes).
- **Formats present:** `.csv` (`95`), no extension (`1`). No `.json`, `.txt`, `.xlsx`, or `.xls` files.

#### A. Static Benign CSVs (`Static-Benign-CSVs/`)
All 5 files have **no header row** and **9,504 columns** (inspected first 100 rows with `header=None`: column `0` is a 64-char hex SHA-256 `StringDtype`, columns `1`–`9503` are `int64`).

| File | Rows (Lines) | Columns | Size (Bytes) |
|---|---:|---:|---:|
| `Ben0.csv` | 32,084 | 9,504 | 612,017,209 |
| `Ben1.csv` | 47,861 | 9,504 | 912,991,048 |
| `Ben2.csv` | 42,635 | 9,504 | 813,300,851 |
| `Ben3.csv` | 7,847 | 9,504 | 149,688,343 |
| `Ben4.csv` | 31,754 | 9,504 | 605,735,130 |
| **Total** | **162,181** | **9,504** | **3,093,732,581** |

#### B. Static Malicious CSVs (`Static-Malicious-CSVs/`)
All 14 files have **no header row** and **9,504 columns** (inspected first 10 rows with `header=None`: column `0` is a 64-char hex SHA-256 `StringDtype`, columns `1`–`9503` are `int64`).

| File | Rows (Lines) | Columns | Size (Bytes) |
|---|---:|---:|---:|
| `Adware.csv` | 47,210 | 9,504 | 899,053,057 |
| `Backdoor.csv` | 1,538 | 9,504 | 29,289,131 |
| `Banker.csv` | 887 | 9,504 | 16,890,621 |
| `Dropper.csv` | 2,302 | 9,504 | 43,835,306 |
| `FileInfector.csv` | 669 | 9,504 | 12,739,443 |
| `NoCategory.csv` | 2,296 | 9,504 | 43,723,149 |
| `PUA.csv` | 2,051 | 9,504 | 39,058,757 |
| `Ransomware.csv` | 6,202 | 9,504 | 118,096,318 |
| `Riskware.csv` | 97,349 | 9,504 | 1,854,031,612 |
| `Scareware.csv` | 1,556 | 9,504 | 29,630,770 |
| `SMS.csv` | 3,125 | 9,504 | 59,505,772 |
| `Spy.csv` | 3,540 | 9,504 | 67,411,084 |
| `Trojan.csv` | 13,559 | 9,504 | 258,205,138 |
| `Zeroday.csv` | 13,340 | 9,504 | 254,038,846 |
| **Total** | **195,624** | **9,504** | **3,725,509,004** |

#### C. Dynamic CSVs (Out of Scope for Static-Only Modeling)
- `Dynamic-BeforeAndAfterReboot/`: 28 CSVs, 53,467 total lines (including headers). Sample `Adware_before_reboot_Cat.csv` has 144 columns (`Memory_PssTotal`, ..., `Logcat_total`, `Process_total`, `Hash`, `Category`, `Family`).
- `full_dynamic_andmal2020.csv`: 53,440 lines (53,439 data rows + header), 145 columns (`141` `int64`, `4` `StringDtype`: `Hash`, `Category`, `Family`, `Reboot`; 23,921,170 bytes).

#### D. Duplicate Dataset Directories in CIC
| Primary Directory | Duplicate Directory | File Count Match | Size Match | Same Inode |
|---|---|---:|---:|---:|
| `Static-Benign-CSVs/` | `static/CCCS-CIC-Benign-CSVs/` | 5 / 5 | 5 / 5 | 0 / 5 |
| `Static-Malicious-CSVs/` | `static/CCCS-CIC-Malicious-CSVs/` | 14 / 14 | 14 / 14 | 0 / 14 |
| `Dynamic-BeforeAndAfterReboot/` | `dynamic/AndMal2020-Dynamic-BeforeAndAfterReboot/AndMal2020-dynamic-BeforeAndAfterReboot/` | 28 / 28 | 28 / 28 | 0 / 28 |

---

### 1.4 Benign & Malware APK Inventory (`b/` and `m/`)

| Android Version Folder | Benign (`b/`) APKs | Malware (`m/`) APKs |
|---|---:|---:|
| `Android12` | 153 | 336 |
| `Android12L` | 174 | 127 |
| `Android13` | 178 | 217 |
| `Android14` | 173 | 73 |
| `Android15` | 186 | 60 |
| `Android16` | 177 | 15 |
| **Total** | **1,041** | **828** |

- **File formats:** 100% `.apk` in both `b/` and `m/` (0 non-APK files).
- **Empty (0-byte) files:** `0` in `b/`, `0` in `m/`.
- **Size range:**
  - `b/`: `1,062,082` bytes to `317,571,868` bytes.
  - `m/`: `443,565` bytes to `621,063,936` bytes.
- **Duplicates / Overlap / Suspicious names:** `0` duplicates within `b/`, `0` duplicates within `m/`, `0` filename overlap between `b/` and `m/`, `0` suspicious filenames.

---

### 1.5 Development Environment & Missing Dependencies

- **Python:** `3.12.3` (`/usr/bin/python3`)

| Package | Status / Version |
|---|---|
| `androguard` | `4.1.4` |
| `pandas` | `3.0.6` |
| `numpy` | `2.5.3` |
| `scikit-learn` (`sklearn`) | `1.9.1` |
| `scipy` | `1.18.1` |
| `matplotlib` | `3.11.2` |
| `seaborn` | `0.13.2` |
| `pyarrow` | `25.0.1` |
| `joblib` | `1.6.0` |
| `tqdm` | `4.70.1` |
| `pytest` | Not installed |
| `lightgbm` | Not installed |
| `xgboost` | Not installed |
| `openpyxl` | Not installed |
| `xlrd` | Not installed |

---

### 1.6 Key Findings & Potential Dataset Issues
1. **Headerless CIC Static CSVs:** All 19 static CSVs (`Ben0`–`Ben4`, 14 malicious category CSVs) have no header row (9,504 unnamed columns: SHA-256 + 9,503 integer features) and no feature-name mapping file in `datasets/CCCS-CIC-AndMal-2020/`. Reading them without `header=None` will treat the first sample as column names. Aligning Androguard-extracted features to exact CIC column indices will require an external CIC-AndMal-2020 feature dictionary.
2. **Duplicate CIC Directories:** `static/` and `dynamic/` contain full disk duplicates of `Static-Benign-CSVs/`, `Static-Malicious-CSVs/`, and `Dynamic-BeforeAndAfterReboot/`.
3. **Large CSV Memory Footprint:** `Riskware.csv` (1.85 GB) and `Ben1.csv` (913 MB) are large; full-dataset loading in pandas requires chunked/streaming reads or Parquet conversion.
4. **Android-Version Skew in `m/`:** `b/` is balanced across Android 12–16 (153–186 per folder), while `m/` is skewed toward `Android12` (336) and `Android13` (217) with small counts in `Android15` (60) and `Android16` (15). Models could inadvertently learn OS-version/SDK-level proxies if not controlled during splitting and feature selection.
5. **Empty `.gitignore`:** Currently 0 bytes; APKs, CSVs, and future outputs are not ignored.

---

### 1.7 Recommended Next Step
- **Task 2 (Project Setup & Static Feature Schema Design):** Configure `.gitignore` and `requirements.txt`, test `androguard 4.1.4` (read-only) on a small sample of APKs from `b/` and `m/` to benchmark parsing and failure modes, and define the static feature schema and split strategy.


---

## Task 2A: CIC 2020 Feature Schema Investigation (Read-Only)

### 2A.1 Actions Performed & Methods Used
- Inspected all 19 static CSVs (`Ben0`–`Ben4` and 14 malicious category CSVs) using `pandas.read_csv(..., header=None, nrows=200)` and deeper 2,000-row / full-file slices on `Ben3.csv`, `FileInfector.csv`, and `Banker.csv` to avoid unnecessary memory load.
- Checked column counts, column `0` hash lengths, non-negative integer ranges, zero sparsity, and which columns contain values `> 1`.
- Computed exact SHA-256 hashes for all files in the 3 duplicate directory pairs inside `datasets/CCCS-CIC-AndMal-2020/`.
- Conducted external literature/repository research on CCCS-CIC-AndMal-2020, DIDroid, and `ahlashkari/AndroidAppLyzer` (`Unique_Lists`).

---

### 2A.2 Structure of the 9,504 Columns Across All 19 Static CSVs
- **Column Count:** `9,504` columns in every file (`19 / 19` verified).
- **Column `0` (Sample Identifier):**
  - `Static-Benign-CSVs/` (`Ben0.csv`–`Ben4.csv`, first 200 rows each): **64-character hex SHA-256** (`id_lens=[64]`).
  - `Static-Malicious-CSVs/` (all 14 CSVs, first 200 rows each): **32-character hex MD5** (`id_lens=[32]`).
- **Columns `1..12` (12 Integer Count Features):**
  - Non-negative `int64` counts with values `> 1` observed across all 19 files.
  - Sample ranges in `Ben3.csv` (first 2,000 rows): `max` values for cols `1..12` are `[5548, 741, 14, 1020, 99, 73, 38, 99, 66, 28, 27, 8]`.
- **Columns `13..9503` (9,491 Binary Indicator Features):**
  - Strictly `{0, 1}` in all inspected slices, with extreme sparsity:

| Sample File | Rows Inspected | Min | Max | Negatives | Sparsity (`== 0`) | Columns `> 1` |
|---|---:|---:|---:|---:|---:|---|
| `Ben3.csv` | 2,000 | 0 | 5,548 | 0 | 99.7575% | `1..12` |
| `FileInfector.csv` | 669 | 0 | 2,190 | 0 | 99.7182% | `1..12` |
| `Banker.csv` | 887 | 0 | 1,587 | 0 | 99.7456% | `1..12` |

---

### 2A.3 Feature-Name Mapping & External Research Findings
- **Local mapping:** None exists in `datasets/CCCS-CIC-AndMal-2020/` (all 19 static CSVs are headerless and no `Unique_Lists` or dictionary file is present).
- **External documentation (`CCCS-CIC-AndMal-2020`, DIDroid, `ahlashkari/AndroidAppLyzer`):** Confirms the 9,503 static features are distributed as **unlabelled/indexed static features** extracted from APK manifests/structure (originally via `AndroidAppLyzer` / `apktool` + `Unique_Lists` in CIC's pipeline, as referenced in `ahlashkari/AndroidAppLyzer` Issue #10 and DIDroid).
- **Unverified exact indices:** Exact 1-to-1 column-index-to-name mappings for `1..12` and `13..9503` remain **unverified** locally and are not assumed.

---

### 2A.4 Static vs. Dynamic Classification

| Category | Present in 9,503 Static CSVs? | Reproducible via Androguard (`4.1.4`)? | Notes |
|---|---|---|---|
| **A. Manifest-based static features** (Permissions, Activities, Services, Receivers, Providers, Intent actions/categories, Metadata, System features) | Yes (documented primary source) | Yes | Extracted from `AndroidManifest.xml` without execution. |
| **B. Code-based static features** (API/method references, DEX indicators, structural attributes) | Partially / Documented | Yes | Static references only; never treated as runtime execution. |
| **C. Dynamic features** (Memory, network, battery, logcat, runtime process counts, runtime API behavior) | No (stored separately in `Dynamic-BeforeAndAfterReboot/` and `full_dynamic_andmal2020.csv`) | No | Excluded from our static-only pipeline. |
| **D. Unknown / unverified indices** | Yes (exact index-to-name mapping for `1..9503`) | N/A | Cannot deterministically map APKs to exact unnamed CIC indices without `Unique_Lists`. |

---

### 2A.5 Exact Duplicate-File Verification (SHA-256)

| Primary Directory | Duplicate Directory | Exact SHA-256 Matches | Mismatches |
|---|---|---:|---:|
| `Static-Benign-CSVs/` | `static/CCCS-CIC-Benign-CSVs/` | 5 / 5 | 0 |
| `Static-Malicious-CSVs/` | `static/CCCS-CIC-Malicious-CSVs/` | 14 / 14 | 0 |
| `Dynamic-BeforeAndAfterReboot/` | `dynamic/AndMal2020-Dynamic-BeforeAndAfterReboot/AndMal2020-dynamic-BeforeAndAfterReboot/` | 28 / 28 | 0 |

---

### 2A.6 Recommended Feature Extraction Strategy
1. Treat the CIC static CSVs (`Static-Benign-CSVs/` + `Static-Malicious-CSVs/`) as a **separate high-dimensional benchmark dataset** (reading with `header=None` and handling SHA-256 vs MD5 in column `0`).
2. Build a **clean, named, reproducible static feature extractor with `androguard 4.1.4`** for `b/` and `m/` covering manifest counts/indicators and code/DEX static features, while auditing/excluding SDK-version proxies due to the Android 12–16 skew in `m/`.
3. *(Optional)* Inspect `ahlashkari/AndroidAppLyzer`'s `Unique_Lists` if exact CIC column-index recovery is desired later.

---

## Task 2B: CIC Static Feature Documentation & Mapping (Read-Only)

### 2B.1 Separation of Documented, Reproducible, and Unverified Knowledge
- **Documented (Official CIC Webpage & `AndroidAppLyzer` Docs):** `https://www.unb.ca/cic/datasets/andmal2020.html` documents 14 static feature groups, matching `ahlashkari/AndroidAppLyzer`'s Static Analyzer description (extracted via `apktool`, `grep`, `Create_Unique_Listes.py`, and `Create_Vector.py`).
- **Reproducible (Verified with `androguard 4.1.4`):** All 14 documented feature groups can be extracted statically from APKs in `b/` and `m/` using `androguard.core.apk.APK` (verified on a sample APK from `b/Android12/`), `lxml` manifest XML queries, and `os.path.getsize` / ZIP archive inspection, subject to standardized counting conventions for icons/media/size.
- **Unverified (9,503 CSV Column Indices):** The 9,503 unnamed columns in `Static-Benign-CSVs/` and `Static-Malicious-CSVs/` **do not** correspond 1-to-1 to the 14 groups. `AndroidAppLyzer` flattens discrete tokens from `Unique_Lists` into `9,491` binary (`0`/`1`) columns (`13..9503`) alongside `12` integer count columns (`1..12`). Exact index-to-name mapping remains **unverified** without CIC's `Unique_Lists`.

---

### 2B.2 CIC Static Feature Mapping Table (`androguard 4.1.4`)

| # | CIC Feature Name | Official Description | Extraction Method | Androguard `4.1.4` API / APK Source | Output Data Type | Reproducibility Status | Known Limitations |
|---:|---|---|---|---|---|---|---|
| 1 | **Package Name** | Unique Android app package ID | Parse `<manifest package=...>` | `apk.get_package()` | `str` (ID, not direct ML feature) | Reproducible | High-cardinality identifier; use for grouping/dedup only |
| 2 | **Activities** | Declared UI screens (`<activity>`) | Parse `<activity>` tags | `apk.get_activities()` | `int` count + `list[str]` | Reproducible | Dynamic/plugin activities not in manifest are invisible statically |
| 3 | **Services** | Background components (`<service>`) | Parse `<service>` tags | `apk.get_services()` | `int` count + `list[str]` | Reproducible | Scheduled jobs (`WorkManager`/`JobScheduler`) appear in DEX, not manifest |
| 4 | **Receivers / Providers** | Broadcast receivers & content providers | Parse `<receiver>` & `<provider>` tags | `apk.get_receivers()`, `apk.get_providers()` | `int` counts + `list[str]` | Reproducible | Runtime `registerReceiver()` calls appear in DEX only |
| 5 | **Intent Actions** | Action strings in `<intent-filter>` | Parse `<action>` tags in manifest XML | `apk.get_intent_filters(...)` / XML `.findall('.//action')` | `int` count + `list[str]` | Reproducible | Programmatic intents in DEX are separate from manifest filters |
| 6 | **Intent Categories** | Category strings in `<intent-filter>` | Parse `<category>` tags in manifest XML | `apk.get_intent_filters(...)` / XML `.findall('.//category')` | `int` count + `list[str]` | Reproducible | Programmatic categories in DEX are separate from manifest filters |
| 7 | **Permissions** | Requested/declared permissions | Parse `<uses-permission>` & `<permission>` | `apk.get_permissions()`, `apk.get_declared_permissions()` | `int` count + `list[str]` | Reproducible | Also check `<uses-permission-sdk-23>` in XML |
| 8 | **Meta-Data** | `<meta-data>` entries in manifest | Parse `<meta-data>` tags in XML | `apk.get_android_manifest_xml().findall('.//meta-data')` | `int` count + `list[str]` | Reproducible | Values may reference `@string/...` resources via `ARSCParser` |
| 9 | **System Features** | Hardware/software `<uses-feature>` | Parse `<uses-feature>` tags | `apk.get_features()` / XML `.findall('.//uses-feature')` | `int` count + `list[str]` | Reproducible | Apps may omit `<uses-feature>` while still calling hardware APIs |
| 10 | **Number of Icons** | Count of icon assets | Inspect `res/mipmap*` / `res/drawable*` + `get_app_icon()` | `apk.get_app_icon()`, `apk.get_files()`, `apk.get_files_types()` | `int` | Reproducible (convention-dependent) | Adaptive `.xml` icons and density buckets can shift counts vs `apktool` |
| 11 | **Number of Pictures** | Count of image files | Filter `get_files()`/`get_files_types()` by image extensions | `apk.get_files()`, `apk.get_files_types()` | `int` | Reproducible (convention-dependent) | Overlap with icons & `.9.png`/vector `.xml` requires fixed rules |
| 12 | **Number of Videos** | Count of video files | Filter `get_files()`/`get_files_types()` by video extensions | `apk.get_files()`, `apk.get_files_types()` | `int` | Reproducible (convention-dependent) | Extensionless/obfuscated assets may require magic-byte checks |
| 13 | **Number of Audio Files** | Count of audio files | Filter `get_files()`/`get_files_types()` by audio extensions | `apk.get_files()`, `apk.get_files_types()` | `int` | Reproducible (convention-dependent) | Requires a fixed extension/MIME definition |
| 14 | **Application Size** | Size of the Android app | File size on disk (or uncompressed ZIP sum) | `os.path.getsize(apk_path)` | `int` (bytes) | Reproducible (convention-dependent) | Compressed `.apk` bytes vs decompressed `apktool` directory size |

---

### 2B.3 Implementation Notes & Proposed Additional Static Features
- **Androguard `4.1.4` Notes:** Suppress verbose `loguru` debug logs (`logger.disable('androguard')`), wrap `APK(...)` in per-file error handling, and build vocabulary-based binary indicators strictly from the **training split** to prevent data leakage.
- **Proposed Additional Static Features (Beyond CIC's 14 Groups):**
  1. **DEX & Bytecode Structure:** `classes*.dex` count (`len(list(apk.get_dex_names()))`), total DEX size, DEX-to-APK size ratio, class/method/string counts.
  2. **Static API / Class References (Not runtime execution):** Presence/counts of `DexClassLoader`, reflection, `Runtime.exec`/`ProcessBuilder`, `SmsManager`, `TelephonyManager`, `AccessibilityService`, `Cipher`, and HTTP client APIs.
  3. **Security-Sensitive Manifest Flags:** Exported component counts (`android:exported="true"`), `debuggable`, `usesCleartextTraffic`, `allowBackup`.
  4. **Native Code & Embedded Payloads:** `.so` native library counts/ABIs (`lib/<abi>/*.so`), embedded `.dex`/`.jar`/`.apk` files in `assets/` or `res/raw/`.
  5. **Signing Certificate Metadata:** Signature scheme / certificate count, issuer/self-signed indicators, validity period.
  6. **SDK Audit Metadata:** `minSdkVersion`, `targetSdkVersion`, `compileSdkVersion` (logged for stratified splitting and bias auditing due to Android 12–16 skew in `m/`).

---

## Task 3: Preliminary Static Feature Schema Finalization (`research` + `plan`)

### 3.1 Verified API & Performance Benchmarks (`androguard 4.1.4`)
Tested on `b/Android12/00A0A73DA010CEDEC0AF39CF34665BF003B9BA4DD55C599836D1EA0E42AA75C6.apk` (14,313,463 bytes, 5 DEX files):
- **`APK(path)`:** Manifest, ZIP, and certificate APIs (`get_androidversion_code()`, `get_androidversion_name()`, `is_signed()`, `is_signed_v1/v2/v3()`, `get_certificates()` returning `asn1crypto.x509.Certificate`, `get_all_dex()`, `get_dex()`) verified in **< 1s**.
- **`androguard.core.dex.DEX(db)`:** Parsed all 5 DEX files in **25.31s** (`classes=29,988`, `methods=232,917`, `strings=216,477`).
- **`AnalyzeAPK(path)`:** Full `Analysis` object (`get_classes()`, `get_external_classes()`, `get_methods()`, `get_internal_methods()`, `get_external_methods()`, `get_strings()`) reported `classes=31,489`, `ext_classes=1,501`, `methods=223,300`, `strings=173,432` in **~1m40s**.
- **Design implication:** Sequential `AnalyzeAPK` or `DEX` across 1,869 APKs would be prohibitive; Task 4 should use `APK()` + lightweight DEX header/table parsing + `multiprocessing` with per-APK timeouts.

---

### 3.2 Preliminary Feature Dictionary Summary (Groups A–H + Metadata)

#### Metadata & Audit Fields
`sample_id`, `apk_filename`, `relative_apk_path`, `sha256`, `label` (`0`=benign, `1`=malware), `android_version` (Audit-only), `extraction_status` (`ok`/`partial`/`failed`), `manifest_parse_ok`, `dex_parse_ok`, `cert_parse_ok`.

#### Feature Groups & Tier Prioritization

| Tier | Category | Features Included | Role |
|---|---|---|---|
| **Tier 1 (Essential)** | A. CIC-Compatible | `package_name` (Metadata), `num_activities`, `num_services`, `num_receivers`, `num_providers`, `num_intent_actions`, `num_intent_categories`, `num_permissions`, `num_dangerous_permissions`, `num_metadata`, `num_system_features`, `apk_size_bytes`, raw lists (`raw_permissions`, `raw_activities`, `raw_services`, `raw_receivers`, `raw_providers`, `raw_intent_actions`, `raw_intent_categories`, `raw_metadata_names`, `raw_system_features`) | ML feature / Raw feature |
| **Tier 1 (Essential)** | B. DEX & Code | `num_dex_files`, `total_dex_size_bytes`, `num_classes`, `num_methods` | ML feature |
| **Tier 1 (Essential)** | C. Static API Refs | `api_ref_sms_count`, `api_ref_telephony_count`, `api_ref_location_count`, `api_ref_network_count`, `api_ref_reflection_count`, `api_ref_dyn_load_count`, `api_ref_exec_count`, `api_ref_accessibility_count` | ML feature |
| **Tier 1 (Essential)** | D. Manifest Security | `num_exported_activities`, `num_exported_services`, `num_exported_receivers`, `num_exported_providers`, `is_debuggable`, `min_sdk_version` (Audit-only), `target_sdk_version` (Audit-only) | ML feature / Audit-only |
| **Tier 1 (Essential)** | E. Native & Embedded | `num_native_libs`, `num_embedded_dex`, `num_embedded_jar_apk` | ML feature |
| **Tier 1 (Essential)** | H. APK & Cert | `raw_cert_sha256`, `raw_cert_issuer`, `raw_cert_subject` | Raw feature (never ML) |
| **Tier 2 (Useful)** | A–H | `num_icons`, `num_pictures`, `num_declared_permissions`, `dex_to_apk_size_ratio`, `num_strings`, `avg_methods_per_class`, `api_ref_contacts_count`, `api_ref_camera_audio_count`, `api_ref_crypto_count`, `api_ref_webview_count`, `num_external_method_refs`, `raw_api_references`, `allow_backup`, `uses_cleartext_traffic`, `native_abis`, `num_assets_files`, `num_total_zip_files`, `num_static_urls`, `num_http_urls`, `num_https_urls`, `num_static_ipv4`, `pct_short_class_names`, `version_code` (Audit-only), `is_signed`, `signed_v1`, `signed_v2`, `signed_v3`, `num_certificates`, `cert_validity_days`, `cert_is_self_signed` | ML / Raw / Audit |
| **Tier 3 (Exploratory)** | A, C, E–H | `num_videos`, `num_audio_files`, `num_component_permissions`, `api_ref_file_io_count`, `raw_native_libs`, `raw_urls`, `raw_domains`, `raw_ips`, `num_crypto_algo_strings`, `num_base64_like_strings`, `max_string_entropy`, `version_name` (Metadata) | ML / Raw / Metadata |

---

### 3.3 Output Datasets & Storage Strategy
1. `android_static_features.csv` — Master dataset (1 row per APK: metadata, audit flags, scalar static features).
2. `android_static_raw_features.csv` — High-cardinality raw lists stored as JSON-encoded strings (`json.dumps(...)`), or companion `.jsonl`/Parquet, keyed by `sample_id`/`sha256`/`label`.
3. `android_static_ml_features.csv` — Strictly ML-safe numeric/boolean features + train-only-fitted vocabulary columns; excludes `sample_id`, `apk_filename`, `relative_apk_path`, `sha256`, `package_name`, `version_name`, `raw_cert_sha256`, `android_version`, and raw SDK fields (unless in dedicated ablation).
4. `feature_dictionary.csv` — 11-column schema (`feature_name`, `category`, `description`, `data_type`, `extraction_source`, `extraction_method`, `CIC_mapping`, `feature_role`, `priority`, `missing_value_policy`, `limitations`).

---

### 3.4 Missing-Value, Leakage Prevention & Task 4 Order
- **Missing-Value Strategy:** Never coerce failed extractions to `0`; emit `NaN` whenever `manifest_parse_ok`, `dex_parse_ok`, or `cert_parse_ok` is `False`, and impute inside train-only `sklearn` pipelines (`SimpleImputer(..., add_indicator=True)`).
- **Leakage Prevention:** Exact SHA-256 deduplication + cross-class (`b/` vs `m/`) duplicate check; `StratifiedGroupKFold` grouped by `package_name`; train-only vocabulary fitting; OS-version (`Android12`–`Android16`) skew auditing; CIC dataset untouched and not falsely aligned 1-to-1 to unnamed indices `1..9503`.
- **Task 4 Implementation Order:** (1) `.gitignore` + `requirements.txt` + `src/`/`tests/` setup → (2) SHA-256 inventory & dedup audit → (3) Lightweight single-APK extractor + unit tests → (4) Parallelized batch extraction with timeouts → (5) Post-extraction audit & ML dataset builder.

---

## Task 4A: Project Setup and Extraction Architecture (`plan` + `research`)

### 4A.1 Host Resources & DEX Parsing Benchmarks
- **Host:** `8` CPU cores, `15 GiB` RAM (`7.9 GiB` available, `4.0 GiB` swap), `831 GiB` free disk space on `/media/pranav/HP P900`.
- **DEX Benchmark** on `b/Android12/00A0A73DA010CEDEC0AF39CF34665BF003B9BA4DD55C599836D1EA0E42AA75C6.apk` (`14.3 MB`, `5` DEX files, `33,571,024` uncompressed DEX bytes):

| Method | Runtime | Classes | Defined Methods | Method IDs (Ref+Def) | Strings |
|---|---:|---:|---:|---:|---:|
| `androguard.core.apk.APK` (manifest/ZIP/cert) | < 1s | — | — | — | — |
| Pure-Python DEX binary parser (`struct` + ULEB128) | **0.5212s** | 29,988 | 200,522 | 232,917 | 216,477 |
| `androguard.core.dex.DEX` | 25.31s | 29,988 | — | 232,917 | 216,477 |
| `AnalyzeAPK` (full `Analysis` xrefs) | ~1m40s | 31,489 (+1,501 ext) | — | 223,300 | 173,432 |

- **Key Finding:** `DEX.get_methods()` counts `method_ids` (all referenced + defined methods), whereas parsing `class_data_item` separately yields exact `defined_methods` (`200,522` vs `232,917`), and runs ~48× faster (`0.52s` vs `25.31s`).

---

### 4A.2 Recommended Folder Structure & Files to Create
Keep `b/`, `m/`, and `datasets/` untouched at `/media/pranav/HP P900/apks/`:
- **Root files:** `.gitignore`, `requirements.txt`, `README.md`, `report.md`
- **Documentation:** `documentation/feature_dictionary.csv`
- **Source (`src/`):** `__init__.py`, `config.py`, `inventory.py`, `aggregator.py`, `validator.py`, `ml_builder.py`, plus `src/extractors/` (`__init__.py`, `metadata.py`, `manifest.py`, `media.py`, `dex_structure.py`, `api_refs.py`, `network.py`, `native_embedded.py`, `certificate.py`)
- **Tests (`tests/`):** `test_inventory.py`, `test_manifest.py`, `test_dex_structure.py`, `test_media_native.py`, `test_certificate.py`, `test_fault_isolation.py`, `test_validator.py`
- **Outputs & Logs:** `outputs/` (`inventory.csv`, `duplicate_audit.csv`, `android_static_features.csv`, `android_static_raw_features.csv`, `android_static_ml_features.csv`, `extraction_errors.csv`, `validation_report.csv`) and `logs/`

---

### 4A.3 Key Architectural Decisions
- **Independent Error Isolation:** Each extractor returns `(features_dict, raw_dict, ok_bool, error_msg)`. Failures set `parse_ok=False` and `NaN` for that module's fields without aborting other modules.
- **DEX Performance & Memory Bounds:** Use direct binary DEX parsing + `multiprocessing` capped at `4` workers (`maxtasksperchild=20`), `90s` per-APK timeout, and low-concurrency (`1–2` workers) for APKs `> 150 MB` (up to `621.1 MB` in `m/`) to stay safely within `7.9 GiB` available RAM.
- **Dependencies (`requirements.txt`):** `androguard==4.1.4`, `pandas`, `numpy`, `scikit-learn`, `scipy`, `pyarrow`, `tqdm`, `joblib`, plus `pytest` (to be installed when approved).
- **Implementation Sequence:** (1) Scaffolding & `feature_dictionary.csv` → (2) `inventory.py` + tests + full inventory audit → (3) `extractors/*.py` + unit tests → (4) `aggregator.py` + `validator.py` + small-batch integration test → (5) Full 1,869-APK extraction → (6) `ml_builder.py`.

---

## Task 4B + 4C + 4D: Inventory, DEX Parser Validation & Project Implementation

### 4B. APK Inventory & Duplicate Audit Results (`src/inventory.py`)
Executed on all APKs in `b/` and `m/` using 8 MB streaming SHA-256 reads and path-based deterministic `sample_id` (`sha256(relative_apk_path)[:16]`):
- **Total APKs discovered:** `1,869` (`1,041` benign `label=0`, `828` malware `label=1`) — exact match to Task 1 count.
- **Unique SHA-256 hashes:** `1,869`
- **Unreadable APKs:** `0` | **Empty (0-byte) APKs:** `0`
- **Intra-benign duplicate groups:** `0` | **Intra-malware duplicate groups:** `0` | **Cross-class conflicts:** `0`
- **Sample ID collisions:** `0`
- **Outputs generated:** `outputs/inventory.csv`, `outputs/duplicate_audit.csv`, `outputs/inventory_report.txt`.

---

### 4C. Lightweight DEX Parser Validation & Benchmarks (`src/extractors/dex_structure.py`)
Validated against `androguard.core.dex.DEX` across 6 representative APKs (benign & malware, small & large, single-DEX & multidex). **6/6 passed with zero discrepancies** on `num_dex_files`, `num_classes`, `num_method_ids`, and `num_strings`, while separately counting `num_defined_methods` via `class_data_item` (`direct_methods_size + virtual_methods_size`):

| Sample Tag | APK Size | DEX Size | DEXs | Classes | Defined Methods | Method IDs | Strings | Custom Time (Peak RAM) | Androguard Time (Peak RAM) | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `small_single_benign` | 1.06 MB | 0.70 MB | 1 | 1,029 | 4,896 | 6,418 | 5,789 | 0.532s (2.5 MB) | 1.130s (18.2 MB) | PASS |
| `small_multi_benign` | 5.67 MB | 10.26 MB | 2 | 4,820 | 41,155 | 52,724 | 68,718 | 4.190s (26.8 MB) | 12.178s (164.7 MB) | PASS |
| `large_multi_benign` | 95.14 MB | 26.64 MB | 4 | 24,734 | 142,507 | 201,983 | 199,529 | 15.843s (56.6 MB) | 49.934s (500.9 MB) | PASS |
| `small_single_malware` | 2.47 MB | 4.06 MB | 1 | 4,131 | 27,185 | 32,498 | 24,987 | 3.269s (11.2 MB) | 9.082s (103.9 MB) | PASS |
| `small_multi_malware` | 5.23 MB | 9.51 MB | 2 | 10,668 | 51,472 | 60,441 | 50,858 | 5.149s (26.1 MB) | 17.810s (208.6 MB) | PASS |
| `large_multi_malware` | 105.27 MB | 32.98 MB | 4 | 29,792 | 206,122 | 240,601 | 225,482 | 17.706s (66.8 MB) | 75.165s (538.6 MB) | PASS |

- **Outputs generated:** `outputs/dex_validation_report.csv`, `outputs/dex_benchmark_report.txt`.

---

### 4D. Project Scaffolding, Extractors & Test Verification
- **Created scaffolding & docs:** `.gitignore`, `requirements.txt`, `README.md`, `documentation/feature_dictionary.csv`.
- **Created modules (`src/`):** `config.py`, `inventory.py`, `aggregator.py` (with `multiprocessing.Process` + `terminate()`/`kill()` per-APK timeout), `validator.py`, `ml_builder.py`, and 8 independent extractors under `src/extractors/` (`metadata.py`, `manifest.py`, `media.py`, `dex_structure.py`, `api_refs.py`, `network.py`, `native_embedded.py`, `certificate.py`).
- **Verification (`python3 -m unittest discover -s tests -v`):** **15/15 tests passed in 0.421s** across `test_inventory.py`, `test_dex_structure.py`, `test_manifest.py`, `test_media_native.py`, `test_certificate.py`, `test_fault_isolation.py`, and `test_validator.py`.
- **Status:** Full batch extraction of all 1,869 APKs has **not** been started yet (per instructions); ready for next task approval.

---

## Task 4E: Small-Sample Static Feature Extraction Pilot (30 APKs)

### 4E.1 Sample Selection & Pilot Manifest (`outputs/pilot/pilot_manifest.csv`)
Selected **30** APKs (`15` benign, `15` malware) from `outputs/inventory.csv` covering all 6 Android versions (`Android12`–`Android16`) and smallest/median/largest sizes:
- **Benign (`15`):** `Android12` (3), `Android12L` (3), `Android13` (2), `Android14` (2), `Android15` (2), `Android16` (3).
- **Malware (`15`):** `Android12` (4), `Android12L` (3), `Android13` (2), `Android14` (2), `Android15` (2), `Android16` (2).

### 4E.2 Extraction Statistics, Runtime & Memory
- **Batch status:** `28 ok`, `0 partial`, `0 failed`, `2 timeout` (`TimeoutAfter(120s)`).
- **Per-module success counts:** `manifest_parse_ok: 28/30`, `dex_parse_ok: 28/30`, `cert_parse_ok: 28/30`, `media_parse_ok: 28/30`, `native_parse_ok: 28/30`.
- **Wall-clock runtime:** `317.734s` total (`240s` from the 2 timed-out APKs + `77.734s` across the 28 completed APKs).
- **Peak RSS memory:** `627.04 MB` (parent) / `730.05 MB` (worker child).
- **Output shapes:**
  - `outputs/pilot/android_static_features.csv`: `30 × 83`
  - `outputs/pilot/android_static_raw_features.csv`: `30 × 22` (`0` JSON parse errors)
  - `outputs/pilot/android_static_ml_features.csv`: `30 × 65` (`0` leaked identifier/audit columns)
  - `outputs/pilot/extraction_errors.csv`: `2` rows (`a23a7c5ebc04beb0` `265.46 MB` benign Android15; `87b2b98f3982d7b0` `339.02 MB` malware Android16).

### 4E.3 Validation & Independent Spot-Check Results
- **Automated validator (`outputs/pilot/validation_report.csv`):** **7/7 checks `PASS`** (`row_count_parity`, `sample_id_unique_and_consistent`, `sha256_consistency`, `required_columns_present`, `label_validity`, `manifest_failure_produces_nan`, `dex_failure_produces_nan`).
- **Duplicate & Leakage audit:** `0` duplicate `sample_id`s; `0` forbidden identifier/audit columns in `android_static_ml_features.csv`; `0` raw JSON errors.
- **Independent static spot-checks (against `androguard.core.apk.APK` & `zipfile`):** `3/3` checked APKs (`a34e1b67ea04f14b`, `458c8f5d7c0d9a6b`, `ec387489cd3e54dd`) matched 100% on `package_name`, `num_activities`, `num_dex_files`, and `num_total_zip_files`.
- **Recommendation before full 1,869-APK run:** Increase per-APK timeout for large APKs (`> 150 MB`) from `120s` to `240s`–`300s` (and optionally run `normal_recs` with `2–4` concurrent workers) to capture `>250 MB` APKs without timing out.

---

## Task 4F: Full Static Feature Extraction, Timeout Recovery & Finalization

### 4F.1 Initial Full Extraction & Deadlock Diagnosis
- **Initial run (`src/run_full.py`):** Processed all `1,869` APKs (`<=50 MB`: 4 workers / 120s; `50–150 MB`: 2 workers / 180s; `>150 MB`: 1 worker / 300s) into `outputs/full/checkpoints/`.
  - Initial pass results: `1,776 ok`, `84 timeout`, `6 failed`, `3 partial`.
  - Retry pass (`task-232`): `33` retries attempted; `32/32` logged retries timed out again at `420s`.
- **Root Cause Diagnosis (on `00261bc3f562f9db`, `17.23 MB`):**
  - Direct `extract_single_apk()` completed in `0.808s` (`0.760s` warm) with `status=ok` and `raw_row` size `85,464` chars.
  - **Confirmed Bug:** `multiprocessing.Queue` uses a 64 KB OS pipe; payloads > 64 KB caused the child feeder thread to block while the parent waited in `proc.join()` before draining the queue, deadlocking until timeout.
- **IPC Fix & Unit Tests:**
  - Replaced `mp.Queue` in `src/aggregator.py` and `src/run_full.py` with atomic per-task temporary JSON files (`flush()` + `os.fsync()` + `os.replace()`).
  - `python3 -m unittest discover -s tests -v`: **20/20 tests passed in `3.129s`** (including `150 KB` and `1.5 MB` payloads without deadlock, timeouts, exceptions, corrupt/missing result files, concurrent workers, and checkpoint resume).

---

### 4F.2 Targeted Recovery (`src/recover_timeouts.py`)
- Cancelled `task-232` safely (all `1,902` checkpoint lines intact) and ran `src/recover_timeouts.py` on the `84` unique timed-out APKs (`42` benign, `42` malware) into `outputs/full/checkpoints/recovered.jsonl`.
- **Recovery results:** **84 / 84** completed in **82.5s** (`0` timeouts, `0` failed):
  - `83 ok` (`42` benign, `41` malware)
  - `1 partial` (`31d5268e3b8b1afb`, malware, failed only in `certificate`: `ValueError: X.509 Name objects may not contain the replacement character`).

---

### 4F.3 Final Canonical Dataset (`src/finalize_full.py` → `outputs/full/`)
- **Total unique APKs:** `1,869` (`1,041` benign `label=0`, `828` malware `label=1`).
- **Final status breakdown:**
  - `ok`: **1,859** (`99.46%` — `1,034` benign, `825` malware)
  - `partial`: **4** (`1` benign, `3` malware)
  - `failed`: **6** (`6` benign, `0` malware)
- **Per-module success counts (out of 1,869):**
  - `manifest_parse_ok`: `1,863` (`99.68%`)
  - `dex_parse_ok`: `1,862` (`99.63%`)
  - `cert_parse_ok`: `1,860` (`99.52%`)
  - `media_parse_ok`: `1,863` (`99.68%`)
  - `native_parse_ok`: `1,863` (`99.68%`)
- **Output shapes:**
  - `outputs/full/android_static_features.csv`: `(1869, 83)` (matches all 83 rows of `documentation/feature_dictionary.csv`)
  - `outputs/full/android_static_raw_features.csv`: `(1869, 22)` (`0` JSON parse errors)
  - `outputs/full/extraction_status.csv`: `(1869, 16)` (preserves original status + `recovered_after_ipc_fix` provenance)
  - `outputs/full/extraction_errors.csv`: `34` canonical error rows

---

### 4F.4 Remaining Failed & Partial APKs (No Retry Justified)
- **6 Failed APKs (all benign, exact MiB-multiple sizes indicating truncated/corrupt ZIP archives):**
  - `65bd557b3abd33a2` (`40,894,464` B), `6e132a278d020641` (`87,031,808` B), `d3a68c178f821939` (`30,408,704` B), `e616cd2eaa720dbf` (`8,388,608` B), `ebaf6a9bcd6d751a` (`3,145,728` B), `f30a89d3bb045e4a` (`25,165,824` B) — `BadZipFile` / `EOCD signature not found`. All feature fields preserved as `NaN`.
- **4 Partial APKs (valid features preserved; failed module marked `False` / `NaN`):**
  - `7effe28b4ff8674a` (benign), `c8bfa6288d3486d2` (malware), `31d5268e3b8b1afb` (malware, recovered): failed only in `certificate` (`asn1crypto` X.509 replacement character `ValueError`); manifest, DEX, media, and native features valid.
  - `a82f7ea7e0780065` (malware): failed only in `dex_structure` (`DexParseError: Invalid DEX magic: b'\x00\x00\x00\x00'`); manifest, certificate, media, and native features valid.

---

### 4F.5 Validation & Spot-Check Results
- `outputs/full/validation_report.csv`: **7/7 checks `PASS`** (`row_count_parity`, `sample_id_unique_and_consistent`, `sha256_consistency`, `required_columns_present`, `label_validity`, `manifest_failure_produces_nan` [`6` rows], `dex_failure_produces_nan` [`7` rows]).
- **Schema & JSON checks:** `83/83` feature dictionary parity `PASS`; `0` raw JSON parse errors; `cert_failed=9` & `dex_failed=7` `NaN` invariants `PASS`.
- **Independent spot-checks (4 APKs against `APK()` & `zipfile`):** `00261bc3f562f9db` (recovered benign), `5381454395990aa6` (benign), `921413c5d9ea47a2` (recovered malware), `7a319541ad6fe3bf` (malware) — **4/4 matched 100%** on `package_name`, `num_activities`, `num_dex_files`, and `num_total_zip_files`.
- **Note:** `ml_builder.py` and ML training/evaluation were **not** run in Task 4F.

---

## Task 4G — Complete Feature Inventory and CIC AndMal-2020 Comparison

**Source files inspected:**
- `outputs/full/android_static_features.csv` (`1,869 × 83`)
- `outputs/full/android_static_raw_features.csv` (`1,869 × 22`)
- `documentation/feature_dictionary.csv` (`83 × 11`)
- `src/config.py` (`ML_EXCLUDED_COLUMNS`)

---

### 4G.1 Column & Feature Accounting

It is important to distinguish between raw CSV columns and actual ML-eligible features:
1. **CSV columns (`83` in master, `22` in raw):** Every header in the output CSVs, including identifiers, status flags, and the target label.
2. **Pipeline / Target / Audit Metadata (`14` columns in master):** `sample_id`, `duplicate_group`, `apk_filename`, `relative_apk_path`, `sha256`, `label` (target), `android_version`, `extraction_status`, `manifest_parse_ok`, `dex_parse_ok`, `cert_parse_ok`, `media_parse_ok`, `native_parse_ok`, `total_extract_s`.
3. **Actual APK-Extracted Columns (`69` columns in master):** `83 - 14 = 69`, consisting of:
   - **`63` Model-Eligible Features** (`52` `int` counts/sizes, `8` `boolean` indicators, `3` `float` ratios).
   - **`4` Extracted Audit-Only Fields** (`min_sdk_version`, `target_sdk_version`, `version_code`, `cert_status`).
   - **`2` Extracted Metadata Identifiers** (`package_name`, `version_name`).
4. **Raw Feature Values (`22` columns in `android_static_raw_features.csv`):**
   - `3` join/target keys (`sample_id`, `sha256`, `label`).
   - `19` raw feature columns: `16` JSON-encoded token lists (`raw_permissions`, `raw_declared_permissions`, `raw_activities`, `raw_services`, `raw_receivers`, `raw_providers`, `raw_intent_actions`, `raw_intent_categories`, `raw_metadata_names`, `raw_system_features`, `raw_api_references`, `raw_urls`, `raw_domains`, `raw_ips`, `native_abis`, `raw_native_libs`) + `3` certificate string fields (`raw_cert_sha256`, `raw_cert_issuer`, `raw_cert_subject`). Except for `raw_domains` and certificate strings, these represent detailed token-level counterparts to the scalar counts in `android_static_features.csv`.

> **Audit Note:** `src/config.py`'s `ML_EXCLUDED_COLUMNS` currently omits `total_extract_s` (marked `Audit-only` in `feature_dictionary.csv`), leaving 64 columns if not filtered. `total_extract_s` must be excluded during ML preprocessing so exactly **63** scalar features enter modeling.

---

### 4G.2 Complete Feature Grouping (All 88 Extracted Features: 69 Main + 19 Raw)

| # | Feature Group Name | Count | Exact Features (Main + Raw CSVs) | CIC Alignment |
|---:|---|---:|---|---|
| 1 | **Package & Application Size** | 2 | `package_name`, `apk_size_bytes` | Matches CIC (Groups 1, 14) |
| 2 | **Android Manifest Components** | 8 | `num_activities`, `num_services`, `num_receivers`, `num_providers`, `raw_activities`, `raw_services`, `raw_receivers`, `raw_providers` | Matches CIC (Groups 2, 3, 4) |
| 3 | **Intent Actions & Categories** | 4 | `num_intent_actions`, `num_intent_categories`, `raw_intent_actions`, `raw_intent_categories` | Matches CIC (Groups 5, 6) |
| 4 | **Permissions** | 5 | `num_permissions`, `num_dangerous_permissions`, `num_declared_permissions`, `raw_permissions`, `raw_declared_permissions` | Matches CIC (Group 7) |
| 5 | **Manifest Meta-Data & System Features** | 4 | `num_metadata`, `num_system_features`, `raw_metadata_names`, `raw_system_features` | Matches CIC (Groups 8, 9) |
| 6 | **Application Resources & Media** | 4 | `num_icons`, `num_pictures`, `num_videos`, `num_audio_files` | Matches CIC (Groups 10–13) |
| 7 | **DEX & Code Structure** | 8 | `num_dex_files`, `total_dex_size_bytes`, `dex_to_apk_size_ratio`, `num_classes`, `num_defined_methods`, `num_method_ids`, `num_strings`, `avg_methods_per_class` | **Extra** (Beyond CIC) |
| 8 | **Static API References** | 15 | `api_ref_sms_count`, `api_ref_telephony_count`, `api_ref_contacts_count`, `api_ref_location_count`, `api_ref_camera_audio_count`, `api_ref_network_count`, `api_ref_file_io_count`, `api_ref_reflection_count`, `api_ref_dyn_load_count`, `api_ref_exec_count`, `api_ref_accessibility_count`, `api_ref_crypto_count`, `api_ref_webview_count`, `num_external_method_refs`, `raw_api_references` | **Extra** (Beyond CIC) |
| 9 | **Manifest Security Configuration** | 10 | `num_exported_activities_explicit`, `num_exported_services_explicit`, `num_exported_receivers_explicit`, `num_exported_providers_explicit`, `is_debuggable`, `allow_backup_explicit`, `uses_cleartext_traffic_explicit`, `num_component_permissions`, `min_sdk_version`, `target_sdk_version` | **Extra** (Beyond CIC) |
| 10 | **Native Libraries & Embedded Files** | 7 | `num_native_libs`, `num_embedded_dex`, `num_embedded_jar_apk`, `num_assets_files`, `num_total_zip_files`, `native_abis`, `raw_native_libs` | **Extra** (Beyond CIC) |
| 11 | **Static Network Indicators** | 7 | `num_static_urls`, `num_http_urls`, `num_https_urls`, `num_static_ipv4`, `raw_urls`, `raw_domains`, `raw_ips` | **Extra** (Beyond CIC) |
| 12 | **Obfuscation Heuristics** | 1 | `pct_short_class_names` | **Extra** (Beyond CIC) |
| 13 | **APK & Certificate Metadata** | 13 | `is_signed`, `signed_v1`, `signed_v2`, `signed_v3`, `num_certificates`, `cert_validity_days`, `cert_is_self_issued`, `cert_status`, `version_code`, `version_name`, `raw_cert_sha256`, `raw_cert_issuer`, `raw_cert_subject` | **Extra** (Beyond CIC) |
| — | **Total Extracted Features** | **88** | *(`69` in `android_static_features.csv` + `19` in `android_static_raw_features.csv`; plus `14` pipeline/status/label columns = `83` main CSV cols)* | **6 CIC-aligned (`27`), 7 Extra (`61`)** |

---

### 4G.3 Detailed Comparison With CIC AndMal-2020 (14 Documented Static Groups)

Our **Groups 1–6 (`27` features: `17` main + `10` raw)** map directly to all **14** documented CIC static feature groups:

| # | CIC Documented Group | Our Group (#) & Corresponding Features | Coverage Status | Explanation |
|---:|---|---|---|---|
| 1 | **Package Name** | (1) `package_name` | **Direct** | Extracted from `<manifest package=...>`; retained as Metadata, excluded from ML. |
| 2 | **Activities** | (2) `num_activities`, `raw_activities` | **Direct** | Full list and count of `<activity>` components from `AndroidManifest.xml`. |
| 3 | **Services** | (2) `num_services`, `raw_services` | **Direct** | Full list and count of `<service>` components from `AndroidManifest.xml`. |
| 4 | **Receivers/Providers** | (2) `num_receivers`, `num_providers`, `raw_receivers`, `raw_providers` | **Direct** | Extracted as separate receiver and provider counts and token lists. |
| 5 | **Intent Actions** | (3) `num_intent_actions`, `raw_intent_actions` | **Direct** | Distinct `<action>` names and count from manifest `<intent-filter>` tags. |
| 6 | **Intent Categories** | (3) `num_intent_categories`, `raw_intent_categories` | **Direct** | Distinct `<category>` names and count from manifest `<intent-filter>` tags. |
| 7 | **Permissions** | (4) `num_permissions`, `num_dangerous_permissions`, `num_declared_permissions`, `raw_permissions`, `raw_declared_permissions` | **Direct** | Full requested/declared permission lists and counts (including `<uses-permission-sdk-23>`). |
| 8 | **Meta-Data** | (5) `num_metadata`, `raw_metadata_names` | **Partial** | Extracts `<meta-data>` key names and count; resource-referenced values are not resolved via `ARSCParser`. |
| 9 | **System Features** | (5) `num_system_features`, `raw_system_features` | **Direct** | Extracts `<uses-feature>` names and count from `AndroidManifest.xml`. |
| 10 | **Number of Icons** | (6) `num_icons` | **Partial** | Counted via `res/mipmap*` image/XML rules rather than `apktool`-decompiled icon heuristics. |
| 11 | **Number of Pictures** | (6) `num_pictures` | **Partial** | Counted via raster extensions excluding `res/mipmap*` and vector XMLs; rules may differ from CIC. |
| 12 | **Number of Videos** | (6) `num_videos` | **Partial** | Counted via fixed video extensions; extensionless assets are not checked by magic bytes. |
| 13 | **Number of Audio Files** | (6) `num_audio_files` | **Partial** | Counted via fixed audio extensions; extensionless assets are not checked by magic bytes. |
| 14 | **Application Size** | (1) `apk_size_bytes` | **Direct** | Compressed `.apk` size in bytes (CIC/AndroidAppLyzer may measure `.apk` or decompressed dir size). |

- **CIC Coverage Tally (14 groups):** `9` Direct, `5` Partial, `0` Related, `0` Not covered, `0` Unverified.

---

### 4G.4 Extra Feature Groups Beyond CIC (Groups 7–13: 61 Features)
Our pipeline extends beyond CIC's 14 documented static groups with **7 extra feature groups** (**61** features: `52` in `android_static_features.csv` + `9` in `android_static_raw_features.csv`):
1. **DEX & Code Structure (Group 7, 8 features):** Measures bytecode complexity (`num_classes`, `num_defined_methods` vs `num_method_ids`, `num_strings`, ratios).
2. **Static API References (Group 8, 15 features):** Captures static references to sensitive APIs (Accessibility, Reflection, Dynamic Loading, Runtime/Process exec, SMS, Crypto, etc.) without claiming runtime execution.
3. **Manifest Security Configuration (Group 9, 10 features):** Captures explicit `android:exported`, `debuggable`, `allowBackup`, `usesCleartextTraffic`, component permissions, and SDK audit fields.
4. **Native Libraries & Embedded Files (Group 10, 7 features):** Captures `.so` counts/ABIs and embedded `.dex`/`.jar`/`.apk` payloads.
5. **Static Network Indicators (Group 11, 7 features):** Captures static `http://`/`https://` URLs, domains, and IPv4 strings in DEX without claiming runtime network activity.
6. **Obfuscation Heuristics (Group 12, 1 feature):** `pct_short_class_names`.
7. **APK & Certificate Metadata (Group 13, 13 features):** Captures v1/v2/v3 scheme presence, certificate validity, self-issued status, SHA-256/issuer/subject, and version metadata.

---

### 4G.5 CIC Dataset Comparison Limitations
- The uploaded CIC static CSVs (`Static-Benign-CSVs/`, `Static-Malicious-CSVs/`) contain **9,504** headerless columns: `1` hash identifier (`SHA-256` or `MD5`) + `9,503` unnamed integer features (`12` count columns + `9,491` sparse binary indicators).
- CIC documents **14** broad static feature groups, **not** a 9,503-row column dictionary.
- Because no verified 1-to-1 mapping of all 9,503 CIC column indices to individual feature names exists locally, a column-by-column comparison against CIC's 9,503 columns is **not justified**. All comparisons above are strictly at the **14 documented feature-group level**, and our pipeline does **not** claim exact reproduction of CIC's 9,503 columns.

---

### 4G.6 Task 4G Final Summary
1. **Total main CSV columns (`android_static_features.csv`):** `83`
2. **Total raw CSV columns (`android_static_raw_features.csv`):** `22` (`3` ID/label keys + `19` raw feature columns)
3. **Total actual APK-extracted features:** **`88`** (`69` in main CSV + `19` in raw CSV), of which **`63`** are ML-eligible scalar features, `4` are extracted audit-only fields, `2` are extracted metadata identifiers, and `19` are raw token-list/certificate-string features.
4. **Pipeline/status/label columns excluded from feature count:** `14` in main CSV (`sample_id`, `duplicate_group`, `apk_filename`, `relative_apk_path`, `sha256`, `label`, `android_version`, `extraction_status`, 5 `*_parse_ok` flags, `total_extract_s`).
5. **Feature groups in our pipeline:** `13` groups (`1`–`6` CIC-aligned, `7`–`13` extra).
6. **Features per group:** `1=2`, `2=8`, `3=4`, `4=5`, `5=4`, `6=4`, `7=8`, `8=15`, `9=10`, `10=7`, `11=7`, `12=1`, `13=13` (sum = `88`).
7. **CIC 14-group coverage:** `9` Direct, `5` Partial, `0` Related, `0` Not covered, `0` Unverified (across Groups 1–6, `27` features).
8. **Extra groups beyond CIC:** `7` groups (Groups 7–13, `61` features).
9. **Main differences:** Our pipeline outputs named, typed, `NaN`-aware scalar features + JSON-serialized raw token lists (for train-only vocabulary fitting) and adds 7 extra static analysis groups; CIC outputs 9,503 unnamed pre-vectorized columns without raw token lists or DEX/API/certificate extensions.
10. **Key limitations:** `total_extract_s` must be added to `ML_EXCLUDED_COLUMNS` before ML modeling; `6` truncated APKs have `NaN` features; `4` partial APKs have `NaN` in their failed module (`certificate` or `dex_structure`).
