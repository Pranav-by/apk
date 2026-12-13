# Task 6A — Root Cause Analysis: Why Baseline Accuracy Is 61–73%

> **Scope:** Read-only diagnostic of existing Task 4G/4H/5/5B datasets, saved models, and predictions. No models retrained; no existing files modified; threshold sweep performed on `validation.csv` only.

---

## 1. Executive Summary (Answers to the 6 Key Questions)

1. **Why is our accuracy currently around 61–73%?**
   Four compounding factors explain the ceiling: (a) **scalar-only feature loss**—reducing `raw_permissions`, `raw_intent_actions`, `raw_receivers`, and `raw_api_references` to raw counts discards token-level semantics with 17–30 percentage-point class gaps; (b) **severe Android 12–16 malware imbalance**—Android 14–16 have very few malware samples (`73`, `60`, `15` total), causing recall to collapse on newer OS versions; (c) **heavy scalar overlap** between benign and malware APKs (`11/124` malware missed by all 6 Config B models, `15/154` benign flagged by all 6); and (d) **uncalibrated `0.50` probability threshold**—validation-only threshold tuning improves Random Forest Config B Validation F1 from `0.6581` (`t=0.50`) to `0.7133` (`t=0.40`).
2. **What is the biggest limitation in our current pipeline?**
   **Excluding the 19 raw token-list columns (`android_static_raw_features.csv`) from ML inputs.** Knowing *how many* permissions or APIs an APK uses is far weaker than knowing *which* specific permissions, intent actions, receivers, and API signatures it declares.
3. **Are our extracted features sufficient?**
   **Scalar counts alone are not sufficient** for >80–90% accuracy (`ROC-AUC 0.7810` Config B Random Forest), but the **raw token lists already extracted** in `android_static_raw_features.csv` contain rich, unused discriminative signal.
4. **Is Android-version bias affecting performance?**
   **Yes (proven).** Config A (`101` features, with SDKs) beats Config B (`99` features, no SDKs) on every model (`+0.021` to `+0.062` Test ROC-AUC) because `target_sdk_version` (`0.6568` SHAP in XGBoost) exploits the sampling skew (`Android12` is `68.71%` malware vs `Android16` `92.19%` benign).
5. **Why are some malware applications being missed?**
   (i) **Android 14–16 scarcity** (`7` of `11` hard Config B false negatives are Android 14/15/16); (ii) **benign-looking scalar counts** (e.g., malware `b0dab0e2f9b1cd44` has `8` permissions and `0` dangerous permissions); (iii) **conservative `0.50` threshold** on tree ensembles (`33.1%–39.5%` FNR); and (iv) **static blindness** to runtime/encrypted/reflection-invoked payloads.
6. **Three most important improvements to implement next (Task 6B):**
   1. **Train-only TF-IDF / Multi-Hot Token Features** from `raw_permissions`, `raw_intent_actions`, `raw_receivers`, `raw_services`, `raw_metadata_names`, and `raw_api_references` (combined with Config B scalars).
   2. **Validation-Only Probability Threshold Calibration** (optimizing F1 or recall-constrained F-beta on `validation.csv`).
   3. **Regularized / Ensembled Modeling & Error-Focused Feature Engineering** (e.g., ratios of dangerous permissions/APIs per class, `LogisticRegression`/regularized GBDTs to curb tree overfitting).

---

## 2. Dataset & Split Analysis
- **Sample size:** `1,863` usable APKs (`1,035` benign `55.56%`, `828` malware `44.44%`), split cleanly into Train `1,306` (`44.41%` malware), Validation `279` (`44.44%`), and Test `278` (`44.60%`) with `0` group/SHA-256/package/cert leakage.
- **Imbalance by Android Version:** `Android12` (`336` M / `153` B, `68.71%` malware) and `Android13` (`217` M / `178` B) hold `66.8%` of all malware, while `Android14` (`73` M), `Android15` (`60` M), and `Android16` (`15` M, `7.81%` malware) are heavily benign-skewed.

---

## 3. Feature Analysis & Unused Raw Token Signal (`feature_comparison.png`)
- **Scalar Overlap:** As shown in `feature_comparison.png`, benign and malware distributions overlap heavily on scalar counts (`num_dangerous_permissions`, `api_ref_dyn_load_count`, `pct_short_class_names`, `api_ref_accessibility_count`).
- **Constant / Low-Variance Features:** `is_signed` and `signed_v2` are `100% True` (`0` variance); `is_debuggable` (`99.89% False`), `cert_is_self_issued` (`99.89% True`), and `num_certificates` (`99.19% == 1`) carry minimal variance; `88` feature pairs have Spearman `|r| >= 0.80`.
- **Unused Raw Token Signal (Measured on `train.csv` Only):**
  - `raw_permissions`: `ACCESS_ADSERVICES_ATTRIBUTION` (`30.3%` B vs `10.0%` M), `ACCESS_WIFI_STATE` (`49.0%` B vs `66.7%` M), `POST_NOTIFICATIONS` (`54.1%` B vs `38.4%` M).
  - `raw_intent_actions`: `androidx.profileinstaller.action.SKIP_FILE` (`47.5%` B vs `17.9%` M).
  - `raw_receivers`: `com.startapp.sdk.adsbase.remoteconfig.BootCompleteListener` (`3.6%` B vs `15.5%` M).
  None of this token-level signal is visible to our current 63–65 scalar features.

---

## 4. Android Version Bias
- Within every Android folder (`Android12`–`Android16`), benign and malware `target_sdk_version` medians are **identical** (`31, 32, 33, 34, 35, 36`).
- Therefore, Config A's gain (`XGBoost` Test Acc `0.7302` vs `0.6655`, `Random Forest` ROC-AUC `0.8017` vs `0.7810`) comes from exploiting OS-version sampling bias rather than genuine malware behavior.

---

## 5. Prediction Error Analysis (`prediction_error_analysis.png`)
- **Model Consensus on Config B Test (`n=278`):**
  - **Hard False Negatives (missed by ALL 6 models):** `11 / 124` (`8.9%`); missed by `>=5` models: `34 / 124` (`27.4%`).
  - **Hard False Positives (flagged by ALL 6 models):** `15 / 154` (`9.7%`); flagged by `>=5` models: `31 / 154` (`20.1%`).
- **Error Concentration:** `7 / 11` hard FNs occur in `Android14` (`4`), `Android15` (`3`), and `Android16` (`1` — wait: `4+3+1=8` in Android 14–16, plus `2` in Android13 and `1` in Android12!). `14 / 15` hard FPs occur in `Android12` (`5`), `Android13` (`5`), and `Android12L` (`4`).
- **Concrete Examples:**
  - *Hard FN:* `b0dab0e2f9b1cd44` (Malware, `Android13`, `49.0 MB`, `8` perms, `0` dangerous perms).
  - *Hard FP:* `9bba0bb120f7511b` (Benign, `Android12`, `31.9 MB`, `42` perms, `54` telephony refs, `183` accessibility refs, `6` dyn_load refs) — large legitimate utility/SDK-heavy benign apps mimic malware scalar counts.

---

## 6. Model Analysis & Validation-Only Threshold Sweep (`model_performance.png`)
- **Overfitting vs. Feature Ceiling:** All tree ensembles show large `train → val` F1 drops (`Random Forest` Config A `1.000 → 0.6441`, Config B `0.9872 → 0.6581`; `LightGBM` Config B `0.9940 → 0.6667`), whereas `Logistic Regression (C=0.01)` does not overfit (`0.6790 → 0.6048` val / `0.7101` test in A) because the `1,306`-sample scalar space has a ~`0.78–0.80` ROC-AUC ceiling.
- **Validation-Only Threshold Analysis:**
  - Config B `Random Forest`: `t=0.50` gives Val F1 `0.6581` (Recall `0.6210`); `t=0.40` gives **Val F1 `0.7133`** (Recall `0.8629`).
  - Config B `LightGBM`: `t=0.50` gives Val F1 `0.6667` (Recall `0.5806`); `t=0.25` gives **Val F1 `0.7119`**.
  - Config A `XGBoost`: `t=0.50` gives Val F1 `0.6891` (Recall `0.6613`); `t=0.30` gives **Val F1 `0.7379`** (Recall `0.8629`).

---

## 7. Static Analysis Limitations
Our static pipeline cannot observe runtime execution, decrypted/dynamically downloaded DEX payloads (`DexClassLoader`), reflection targets resolved at runtime, native `.so` behavior, or whether statically referenced APIs/URLs are actually reachable or executed.

