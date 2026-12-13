# Final LLM Explainability Report — Android Malware Detection

> **Purpose:** Guide-ready summary explaining what **Qwen 2.5 3B**, **Llama 3.1 8B**, and **Mistral Small 24B** extracted from static APK evidence, how their explanations compare with **LightGBM** and **SHAP**, how well their claims are grounded in actual APK data, and where they agree or disagree with ML.  
> **Scope:** Exact same **278 untouched test APKs** (`154` Benign, `124` Malware). Zero LLM reruns; zero raw JSON dumps; static analysis only (no APK was executed).

---

## 1. Executive Summary & Dataset Coverage

- **ML Reference Baseline (Locked Task 6C):** `LightGBM` (`Config B Structured Only`, SDK versions excluded, validation-locked threshold `0.325`) achieved **66.19% accuracy**, **59.04% precision**, **79.03% malware recall**, **0.6759 F1**, and **0.7709 ROC-AUC** (`TN=86, FP=68, FN=26, TP=98`).
- **LLMs Tested (Zero-Shot, `temperature=0`, Identical System Prompt & Static Evidence):**
  - **Qwen 2.5 3B** (local Ollama CPU): **260 / 278** valid outputs (**93.53%**); `18` failed schema/JSON validation.
  - **Llama 3.1 8B** (local Ollama CPU): **276 / 278** valid outputs (**99.28%**); `2` failed validation.
  - **Mistral Small 24B (4-bit)** (Colab GPU, initial + 87-APK retry merged): **242 / 278** strict valid outputs (**87.05%**); **277 / 278** (**99.64%**) usable after recovering label/probability/confidence from truncated outputs; `1` genuinely unrecoverable (`EV_TEST_0250`).
- **Key Takeaway:** Classical **LightGBM** remains stronger overall (`82` wins vs. `42` losses against the 3-LLM Majority Vote Jury on disagreements), while LLMs provide **human-readable context** that cleared **28** benign ML false alarms and caught **14** malware APKs missed by ML.

### Model Performance & Output Calibration Summary

| Model | Evaluated `n` (Coverage) | Accuracy | Precision | Malware Recall | F1-Score | ROC-AUC | TN / FP / FN / TP | Unique Score Values | Dominant Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| **LightGBM (Config B, `thr=0.325`)** | 278 (100.0%) | **0.6619** | **0.5904** | 0.7903 | **0.6759** | **0.7709** | 86 / 68 / 26 / 98 | Continuous | Calibrated probability |
| **Qwen 2.5 3B** | 260 (93.5%) | 0.5154 | 0.4621 | 0.5259 | 0.4919 | 0.5219 | 73 / 71 / 55 / 61 | 5 (`0.0, 0.05, 0.1, 0.8, 0.85`) | `HIGH` (133), `MEDIUM` (75), `LOW` (52) |
| **Llama 3.1 8B** | 276 (99.3%) | 0.4457 | 0.4440 | **0.9675** | 0.6087 | 0.4968 | 4 / 149 / 4 / 119 | 2 (`0.0, 0.8`) | `HIGH` (**276 / 276 = 100%**) |
| **Mistral 24B (Strict JSON)** | 242 (87.1%) | 0.5620 | 0.5205 | 0.3486 | 0.4176 | 0.5554 | 98 / 35 / 71 / 38 | 7 (`0.1, 0.2, 0.3, 0.7, 0.75, 0.8, 0.85`) | `MEDIUM` (**238 / 242 = 98.3%**) |
| **Mistral 24B (Recovered)** | 277 (99.6%) | 0.5596 | 0.5065 | 0.3171 | 0.3900 | 0.5423 | 116 / 38 / 84 / 39 | Not checked separately | Not checked separately |
| **3-LLM Majority Vote Jury** | 278 (100.0%) | 0.5180 | 0.4709 | 0.6532 | 0.5473 | 0.5357 | 63 / 91 / 43 / 81 | Mean of 3 LLMs | Vote count (`0/3` to `3/3`) |

> **Important Calibration Observation:** All three zero-shot LLMs collapsed their probabilities into coarse buckets (e.g., Llama output `0.8` with `HIGH` confidence on **268 / 276** APKs). By contrast, LightGBM outputs smooth, calibrated probabilities trained on 1,306 APKs.

---

## 2. Human-Readable Prediction Showcase (Representative Test APKs)

Below are 7 real test APKs showing predictions, confidence, scores, suspicious/benign indicators, reasoning, and limitations — formatted cleanly without raw JSON.

| APK ID | Actual | LightGBM (Score) | Qwen 2.5 3B (Score / Conf) | Llama 3.1 8B (Score / Conf) | Mistral 24B (Score / Conf) | Pattern |
|---|---|---|---|---|---|---|
| `EV_TEST_0001` | **BENIGN** | MALICIOUS (`0.844`) | MALICIOUS (`0.85` / HIGH) | MALICIOUS (`0.80` / HIGH) | MALICIOUS (`0.70` / MEDIUM) | All 4 agree (all wrong) |
| `EV_TEST_0002` | **BENIGN** | **BENIGN** (`0.196`) | MALICIOUS (`0.85` / HIGH) | MALICIOUS (`0.80` / HIGH) | **BENIGN** (`0.30` / MEDIUM) | ML + Mistral right; Qwen/Llama panic |
| `EV_TEST_0004` | **BENIGN** | MALICIOUS (`0.655`) | **BENIGN** (`0.05` / MEDIUM) | MALICIOUS (`0.80` / HIGH) | **BENIGN** (`0.30` / MEDIUM) | Qwen + Mistral clear ML false alarm |
| `EV_TEST_0090` | **BENIGN** | MALICIOUS (`0.450`) | **BENIGN** (`0.05` / LOW) | MALICIOUS (`0.80` / HIGH) | **BENIGN** (`0.30` / MEDIUM) | Partial extraction (`cert_parse_ok=False`) |
| `EV_TEST_0155` | **MALICIOUS** | BENIGN (`0.220`) | **MALICIOUS** (`0.85` / HIGH) | **MALICIOUS** (`0.80` / HIGH) | BENIGN (`0.30` / MEDIUM) | Qwen + Llama catch missed malware |
| `EV_TEST_0163` | **MALICIOUS** | **MALICIOUS** (`0.534`) | BENIGN (`0.05` / MEDIUM) | **MALICIOUS** (`0.80` / HIGH) | BENIGN (`0.30` / MEDIUM) | ML + Llama catch obfuscated malware |
| `EV_TEST_0250` | **MALICIOUS** | **MALICIOUS** (`0.649`) | BENIGN (`0.05` / LOW) | **MALICIOUS** (`0.80` / HIGH) | `FAILED` (unrecoverable) | Missing Mistral output (logged) |

### Detailed Reading of Two Key APKs

- **`EV_TEST_0001` (Actual: `BENIGN` — All 4 models predicted `MALICIOUS`):**
  - **Suspicious indicators cited:** `READ_PHONE_STATE` + `INTERNET`, `RECEIVE_BOOT_COMPLETED` + `INTERNET`, `70` activities, `10` services, `10` receivers, `TelephonyManager`, `DexClassLoader`, `Runtime`, `84` WebView refs, `94` accessibility refs, `49` static URLs (`7` HTTP).
  - **Benign indicators cited:** Qwen noted standard component counts; Mistral noted no SMS/camera/contacts triggers or native libraries (yet contradicted itself by also writing *"No accessibility/crypto/webview/dynamic code loading API references"*).
  - **Reasoning summary:** All three LLMs saw persistence (`BOOT_COMPLETED`) + telephony + network + reflection/dynamic loading. In reality, static component names (`com.facebook.ads.AudienceNetworkActivity`, `com.paytm.pgsdk.PaytmPGActivity`) point to ad and payment SDKs inside a benign calculator-style app.
  - **Limitations:** Static analysis cannot tell whether `DexClassLoader` or `READ_PHONE_STATE` runs maliciously or belongs to an embedded ad/payment SDK.

- **`EV_TEST_0004` (Actual: `BENIGN` — ML false alarm cleared by Qwen & Mistral):**
  - **Static evidence:** Only `5` permissions (`2` dangerous: `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`), `4,820` classes, `127` static URLs, **`0.8%` short class names**.
  - **Why ML erred (`0.655`):** High static URL/API counts pushed LightGBM above `0.325`.
  - **Why Qwen (`0.05`) and Mistral (`0.30`) succeeded:** Both noticed minimal dangerous permissions, no exported services/receivers, and no suspicious intent triggers. *(Note: Qwen incorrectly wrote "does not declare dangerous permissions" even though 2 storage permissions were present — flagged in Section 5.)*

---

## 3. Suspicious Feature Analysis (By Category)

Share of each LLM's valid responses whose **`risk_indicators`** list mentions at least one item in each category (keyword/regex matching with word boundaries, so it is an approximation):

| Feature Category | Qwen 2.5 3B (`n=260`) | Llama 3.1 8B (`n=276`) | Mistral 24B (`n=242`) | Why Security Analysts Care |
|---|---:|---:|---:|---|
| **Permissions** (incl. permission combinations) | 120 (**46.2%**) | 252 (**91.3%**) | 214 (**88.4%**) | Access to phone state, SMS, camera, mic, location, or storage. |
| **API references** | 20 (**7.7%**) | 244 (**88.4%**) | 237 (**97.9%**) | Code-level references such as `TelephonyManager`, `HttpURLConnection`, `DexClassLoader`. |
| **Activities / services / receivers** | 7 (**2.7%**) | 28 (**10.1%**) | 165 (**68.2%**) | Background services or `exported` components reachable by other apps. |
| **Intent filters** | 2 (**0.8%**) | 26 (**9.4%**) | 118 (**48.8%**) | Automatic triggers like `BOOT_COMPLETED`, `QUICKBOOT_POWERON`, or `SMS_RECEIVED`. |
| **Network indicators** (URLs, domains, IPs) | 29 (**11.2%**) | 241 (**87.3%**) | 98 (**40.5%**) | Hardcoded URLs, HTTP cleartext traffic, domains, and raw IPv4 addresses. |
| **DEX & code structure** | 24 (**9.2%**) | 5 (**1.8%**) | 37 (**15.3%**) | Unusual DEX size, class count, method count, or string volume. |
| **Obfuscation** (incl. reflection & dynamic loading) | 17 (**6.5%**) | 139 (**50.4%**) | 211 (**87.2%**) | Shortened class names, `java.lang.reflect`, or `DexClassLoader` hiding logic. |
| **Native libraries** | 0 (**0.0%**) | 5 (**1.8%**) | 24 (**9.9%**) | C/C++ `.so` libraries or embedded `.dex`/`.jar`/`.apk` payloads. |
| **Certificate & manifest security** | 4 (**1.5%**) | 34 (**12.3%**) | 23 (**9.5%**) | `is_debuggable`, `allow_backup`, `uses_cleartext_traffic`, or self-issued certs. |

> **Note on Qwen:** Qwen left `risk_indicators` **empty in 125 / 260** valid responses (mostly its `BENIGN` predictions), which is why its rates are low. Llama left it empty in `8 / 276`, Mistral in `2 / 242`.

### Most Frequently Cited Suspicious Permission Combinations (278 Test APKs)

| Capability Combination | Actual in Test Set | Cited by Qwen | Cited by Llama | Cited by Mistral | Security Implication (Potential Capability Only) |
|---|---:|---:|---:|---:|---|
| `BOOT_PERSISTENCE + INTERNET` | 163 | 80 | 114 | 32 | Auto-starts after reboot and can contact remote servers. |
| `CAMERA_OR_AUDIO + INTERNET` | 128 | 78 | 76 | 36 | Potential to capture media and exfiltrate over network. |
| `LOCATION + INTERNET` | 96 | 51 | 66 | 26 | Potential location tracking / profiling (also common in ads/maps). |
| `TELEPHONY_OR_CALL_CAPABILITY + INTERNET` | 73 | 43 | 48 | 31 | Device/SIM/network state access paired with internet (common in SDKs & spyware). |
| `CONTACTS_OR_ACCOUNTS + INTERNET` | 38 | 8 | 24 | 8 | Potential contact/account harvesting. |
| `OVERLAY_CAPABILITY + PERSISTENCE_OR_ACCESSIBILITY` | 35 | 23 | 22 | 7 | Screen-overlay / UI-hijacking risk (banking trojan pattern). |
| `PACKAGE_INSTALL_CAPABILITY + INTERNET` | 20 | 12 | 11 | 8 | Potential dropper behavior (downloading & installing APKs). |
| `SMS_CAPABILITY + INTERNET` | 3 | 0 | 1 | 3 | High-risk OTP theft / SMS-fraud capability. |

> **Critical Reminder:** Static presence of a permission combination or API signature indicates **potential capability**, **never** proof that the app executes it maliciously at runtime.

---

## 4. Explainability Analysis: SHAP (LightGBM) vs. LLMs

> **Provenance Note:** SHAP values below come from the existing **Task 5 Config B baseline** (`task_5_baseline_ml_experiments/shap_importance_config_b.csv`, `mean |SHAP|`). SHAP was not recomputed on the Task 6C LightGBM object.

### Top 15 SHAP Features (Task 5 Config B Baseline)

The right-hand columns show how often each LLM put the matching concept into its **`risk_indicators`** (share of valid responses).

| Rank | SHAP Feature | Mean `|SHAP|` | Qwen | Llama | Mistral | Verdict |
|---:|---|---:|---:|---:|---:|---|
| 1 | `api_ref_telephony_count` | **0.3587** | 20.4% | 50.4% | 79.8% | **Common** |
| 2 | `apk_size_bytes` | **0.2705** | 0.0% | 0.0% | 0.4% | **SHAP-only** |
| 3 | `signed_v1` | **0.2542** | 0.0% | 0.0% | 0.0% | **SHAP-only** |
| 4 | `num_declared_permissions` | **0.2313** | — | — | — | Not measured separately (LLMs talk about *dangerous* permissions) |
| 5 | `api_ref_accessibility_count` | **0.2259** | 12.7% | 52.2% | 52.1% | **Common** (Llama & Mistral) |
| 6 | `api_ref_network_count` | **0.2102** | 8.1% | 87.0% | 84.7% | **Common** (Llama & Mistral) |
| 7 | `num_metadata` | **0.1823** | 0.4% | 0.0% | 0.0% | **SHAP-only** |
| 8 | `num_native_libs` | **0.1817** | 0.4% | 1.8% | 8.7% | Mostly **SHAP-only** |
| 9 | `num_pictures` | **0.1750** | 1.9% | 4.3% | 1.7% | **SHAP-only** |
| 10 | `num_services` | **0.1534** | 1.5% | 7.6% | 43.0% | Mistral-specific overlap |
| 11 | `api_ref_reflection_count` | **0.1502** | 5.4% | 42.0% | 81.4% | **Common** (Llama & Mistral) |
| 12 | `num_total_zip_files` | **0.1479** | 0.0% | 0.0% | 0.0% | **SHAP-only** |
| 13 | `num_defined_methods` / classes | **0.1440** | 12.3% | 51.1% | 19.4% | Partial (mainly Llama, as "high number of method refs") |
| 14 | `pct_short_class_names` | **0.1427** | 1.5% | 19.2% | 4.1% | Weak overlap |
| 15 | `api_ref_dyn_load_count` | **0.1400** | 2.7% | 26.8% | 78.1% | **Common** (Mistral strongest) |

### Overlap Summary: SHAP vs. LLMs
- **Common Findings (Both SHAP & LLMs):** Telephony APIs (`TelephonyManager`), network APIs, accessibility APIs, reflection, and dynamic code loading (`DexClassLoader`). Overlap is driven mainly by **Llama and Mistral**; Qwen rarely lists APIs.
- **SHAP-Only Findings (Statistical Signals LLMs Miss):** `apk_size_bytes`, `signed_v1`, `num_metadata`, `num_pictures`, `num_total_zip_files`, and mostly `num_native_libs` (each under 9% in any LLM's risk list) — structural dataset patterns learned from 1,306 training apps that have no obvious "evil" meaning for a zero-shot LLM.
- **LLM-Only Findings (Semantic Context ML Ignores):** Specific **named SDKs** (e.g., `com.facebook.ads.AudienceNetworkActivity`, `com.paytm.pgsdk.PaytmPGActivity`), exact **permission combinations** (`CAMERA_OR_AUDIO + INTERNET`), and **intent triggers** (`BOOT_COMPLETED`, `QUICKBOOT_POWERON`).
- **Don't Confuse Them:** SHAP measures **how strongly a numeric feature moved a trained tree model's score**. LLM `risk_indicators` reflect **semantic pattern matching against pre-trained security knowledge**.

---

## 5. Evidence Grounding Audit

We programmatically cross-checked specific, testable factual claims in every valid LLM output against the extracted values in `semantic_evidence.jsonl`. Rules checked:

1. Claims of *"no dangerous permissions"* when `num_dangerous_permissions > 0`.
2. Claims of *"multiple DEX files"* when `num_dex_files = 1`.
3. SMS-related risk claims when no SMS permission, SMS API reference, or SMS intent trigger exists.
4. Native-library risk claims when `num_native_libs = 0`.
5. The same API category listed as a risk **and** as *"No ... API references"* in `benign_indicators` (self-contradiction).
6. Permission combinations cited that are **not** present in the APK's `sensitive_permission_combinations`.

`VERIFIED` = none of the rules triggered. `PARTIALLY SUPPORTED` = only a self-contradiction (rule 5) or native-library mismatch (rule 4). `UNSUPPORTED` = a false claim under rules 1–3, or two or more issues. Rules 3, 4, and 6 never triggered. This is a rule-based audit, not a full manual review of every sentence.

| Model | Valid `n` | `VERIFIED` | `PARTIALLY SUPPORTED` | `UNSUPPORTED` | Key Grounding Issues Observed |
|---|---:|---:|---:|---:|---|
| **Qwen 2.5 3B** | 260 | **221 (85.0%)** | 0 (0.0%) | **39 (15.0%)** | `38` false *"no dangerous permissions"* claims (e.g., `EV_TEST_0004`); `1` false *"multiple DEX files"* claim (`EV_TEST_0001` has `num_dex_files=1`). |
| **Llama 3.1 8B** | 276 | **276 (100.0%)** | 0 (0.0%) | 0 (0.0%) | Zero factual contradictions found in checked rules — **but** severe interpretive over-reaction (`97.39%` benign false alarm rate!). |
| **Mistral 24B (Strict)** | 242 | **211 (87.2%)** | **13 (5.4%)** | **18 (7.4%)** | `18` false *"no dangerous permissions"* claims (e.g., `EV_TEST_0010`); `13` **self-contradictions** (listing e.g. `DexClassLoader`/accessibility/webview in `risk_indicators` AND *"No ... API references"* in `benign_indicators`, e.g., `EV_TEST_0001`). |

- **Permission combinations were never invented:** across all three models, **0** cited combinations were absent from the APK's actual evidence (rule 6).
- **Another Qwen example:** for `EV_TEST_0155` (4 dangerous permissions: `CAMERA`, `POST_NOTIFICATIONS`, `RECORD_AUDIO`, `WRITE_EXTERNAL_STORAGE`), Qwen's `limitations` field says *"The application does not have any dangerous permissions declared"* — a false statement in a field the audit rules did not cover.

> **Key Distinction:** **Llama 3.1 8B** passed all checked rules (it mostly restates real counts) yet is *poorly calibrated* (`149 / 153` benign apps flagged as malicious). Passing these rules means its *facts* are right, not that its *conclusions* are right. **Qwen** and **Mistral** made fewer false alarms but sometimes misread short permission lists or contradicted themselves.

---

## 6. ML vs. LLM Agreement & Disagreement Analysis

### Common Valid All-4 Strict Subset (`n=223`)

| Scenario | Count | Share |
|---|---:|---:|
| **All 4 models agree** (LightGBM + Qwen + Llama + Mistral) | **31** (`28` Malicious, `3` Benign) | 13.9% |
| — of which all 4 were **correct** | **21** | 9.4% |
| **ML predicts `BENIGN`, ≥ 2/3 LLMs predict `MALICIOUS`** | **50** (`18` with all 3 LLMs Malicious) | 22.4% |
| **ML predicts `MALICIOUS`, ≥ 2/3 LLMs predict `BENIGN`** | **47** (`3` with all 3 LLMs Benign) | 21.1% |
| **Qwen, Llama, and Mistral disagree among themselves** | **171** | 76.7% |

### Grounded Disagreement Outcomes (`n=278`, Full Test Set)
- **ML vs. 3-LLM Majority Vote Jury (`124` disagreements):**
  - **ML RIGHT & Jury WRONG:** **82 (`66.1%`)** — `51` actual Benign (Jury false alarms) + `31` actual Malware (Jury misses).
  - **Jury RIGHT & ML WRONG:** **42 (`33.9%`)** — `28` actual Benign (ML false alarms cleared) + `14` actual Malware (ML misses caught).
- **Pairwise ML vs. Each LLM:**
  - ML vs. Qwen (`134` disagreements): ML right **84**, Qwen right **50**.
  - ML vs. Llama (`112` disagreements): ML right **86**, Llama right **26**.
  - ML vs. Mistral (`136` disagreements): ML right **82**, Mistral right **54**.
- **Exploratory Hybrid (`ML` + `Qwen/Mistral` only when ML probability is `0.25–0.45`):** Accuracy `66.91%` (+0.72%), F1 `0.6828` (+0.0069), `FP=67`, `FN=25`. *(Exploratory post-hoc check only — must be validated on held-out validation data before deployment.)*

---

## 7. Summary of Findings, Limitations & Next Steps

### Answers to the 5 Project-Guide Questions
1. **What did the three LLMs extract?** Structured risk indicators, benign indicators, confidence levels, and plain-English reasoning covering permissions, APIs, components, intents, network URLs, obfuscation, DEX size, native libs, and certificates — **with zero label or ML leakage**.
2. **Which features & combinations were flagged most?** Combinations `BOOT_PERSISTENCE + INTERNET`, `CAMERA_OR_AUDIO + INTERNET`, `LOCATION + INTERNET`, and `TELEPHONY_OR_CALL_CAPABILITY + INTERNET`, plus telephony, network, accessibility, reflection, and dynamic-loading (`DexClassLoader`) API references.
3. **Why do those indicate risk?** Combined capabilities (e.g., auto-start + internet + device/media access) represent *potential* persistence, tracking, or data exfiltration — though they also occur inside legitimate ad, payment, and utility SDKs.
4. **How do LLM explanations compare with LightGBM & SHAP?** Both highlight telephony, network, accessibility, reflection, and dynamic loading. SHAP additionally relies on trained structural counts (`apk_size_bytes`, `signed_v1`, `num_metadata`, `num_pictures`, `num_total_zip_files`), while LLMs read named SDKs and capability combinations.
5. **What extra explainability value do LLMs add?** Human-readable triage narratives, explicit handling of partial extractions (e.g., `EV_TEST_0090`), and complementary judgment that corrected **42** ML mistakes against the Jury.

### Limitations & Recommended Improvements
- **Zero-shot calibration gap:** Prompting without training examples causes severe probability bucketing (`0.05/0.80/0.85`) and over-reaction (`Llama 97.39%` benign false alarm rate). **Fix:** Few-shot calibration examples from `train.csv` or probability calibration on `validation.csv`.
- **Small-model grounding errors:** `Qwen 2.5 3B` had `18` failed outputs, `38` false *"no dangerous permissions"* claims, and empty `risk_indicators` in `125` responses; `Mistral 24B` had `13` risk/benign self-contradictions and `36` truncated strict-JSON outputs (`1` unrecoverable: `EV_TEST_0250`). **Fix:** Automated post-check verifier flagging contradictions, plus higher `max_new_tokens`.
- **Static-only visibility:** Referenced APIs do not prove runtime execution. **Fix:** Use **LightGBM** as the calibrated primary detector and deploy LLMs strictly as an **evidence-grounded second-opinion / explanation layer** on borderline predictions (`0.25–0.45`) or disagreements.

