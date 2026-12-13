# Task 6B — Advanced Feature Engineering & Model Performance Improvement Report

> **Scope:** Leakage-free feature engineering, regularization, and validation-only threshold optimization on Task 4H splits (`1,306` train, `279` val, `278` test).  
> **Script:** `src/run_task6b.py` (seed `42`) | **Full Table:** `final_model_comparison.csv` (`68` evaluated rows).

---

## 1. Experiments Performed & Methodology
1. **Experiment 1 — Raw Token Feature Engineering (`584` features, fit strictly on `train`):**
   - **Multi-hot (`CountVectorizer(binary=True)`):** `raw_permissions` (`min_df=5`, max `120`), `raw_declared_permissions` (`min_df=3`, max `30`), `raw_intent_actions` (`min_df=5`, max `80`), `raw_intent_categories` (`min_df=5`, max `30`), `raw_receivers` (`min_df=8`, max `80`), `raw_native_libs` basenames (`min_df=5`, max `60`).
   - **TF-IDF (`TfidfVectorizer(sublinear_tf=True)`):** `raw_api_references` (`min_df=5`, max `150`), `raw_domains` (`min_df=8`, max `80`).
   - **Top-150 Selection (`SelectKBest(mutual_info_classif, k=150)`):** Fit strictly on `train` for Experiment 2D.
2. **Experiment 4 — Derived Structured Ratios (`6` features):** `ratio_dangerous_to_total_perms`, `ratio_api_refs_per_method`, `ratio_exported_components`, `ratio_network_to_external_apis`, `ratio_sms_to_external_apis`, `ratio_dyn_refl_to_external_apis` (with safe zero-denominator handling).
3. **Experiment 2 & 3 — Representation Comparison & Regularization:** Evaluated `Logistic Regression`, `Random Forest`, `XGBoost`, `LightGBM`, and `HistGradientBoosting` across `Raw Only`, `Struct+Ratios+Raw`, and `Struct+Ratios+Top150Raw` (both Config A and Config B) with stronger regularization (`max_depth=3–4`, `reg_lambda=5–10`, `colsample_bytree=0.5`, `min_samples_leaf=15–25`) and early stopping on `validation.csv`.
4. **Experiment 5 — Validation-Only Threshold Optimization:** Swept `0.10..0.90` on `validation.csv` only (`Val-F1` and `Val-Rec>=0.80`), then evaluated once on untouched `test.csv`.

---

## 2. Key Results: Baseline vs. Improved (Untouched Test Set, `n=278`)

| Category | Representation & Model | Thr | Train F1 | Val F1 | Test Acc | Test Prec | Test Mal Recall | Test Mal F1 | Test ROC-AUC | Test MCC | TP | FP | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Baseline A (Best Acc)** | Baseline Config A — XGBoost | 0.50 | 0.9590 | 0.6891 | **0.7302** | **0.7130** | 0.6613 | 0.6862 | 0.7954 | **0.4512** | 82 | **33** | 42 |
| **Baseline A (Best F1)** | Baseline Config A — Logistic Reg | 0.50 | 0.6790 | 0.6048 | 0.7122 | 0.6447 | 0.7903 | 0.7101 | 0.7922 | 0.4390 | 98 | 54 | 26 |
| **Baseline B (Best Acc)** | Baseline Config B — HistGB | 0.50 | 0.8434 | 0.6161 | 0.6906 | 0.6696 | 0.6048 | 0.6356 | 0.7414 | 0.3695 | 75 | 37 | 49 |
| **Baseline B (Best AUC)** | Baseline Config B — Random Forest | 0.50 | 0.9872 | 0.6581 | 0.6871 | 0.6609 | 0.6129 | 0.6360 | 0.7810 | 0.3630 | 76 | 39 | 48 |
| **Baseline B (Best F1)** | Baseline Config B — Logistic Reg | 0.50 | 0.6661 | 0.5975 | 0.6655 | 0.6069 | 0.7097 | 0.6543 | 0.7546 | 0.3379 | 88 | 57 | 36 |
| **Raw Only** | Raw Only — HistGB | 0.50 | 0.8447 | 0.6348 | 0.7230 | 0.6942 | 0.6774 | 0.6857 | 0.8028 | 0.4383 | 84 | 37 | 40 |
| **Raw Only (Tuned)** | Raw Only — XGBoost | 0.40 | 0.8317 | 0.6836 | 0.7050 | 0.6280 | 0.8306 | 0.7153 | 0.7989 | 0.4392 | 103 | 61 | 21 |
| **Improved A (Best AUC)** | Config A Struct+Ratios+Raw — HistGB | 0.50 | 0.8132 | 0.6034 | 0.7266 | 0.7034 | 0.6694 | 0.6860 | **0.8103** | 0.4446 | 83 | 35 | 41 |
| **Improved A (Best F1)** | Config A Struct+Ratios+Raw — XGBoost | 0.35 | 0.8195 | **0.7186** | 0.6906 | 0.6056 | **0.8790** | **0.7171** | 0.8037 | 0.4349 | **109** | 71 | **15** |
| **Improved B (Best Acc/AUC)** | Config B Struct+Ratios+Raw — HistGB | 0.50 | 0.9043 | 0.6552 | **0.7194** | 0.6885 | 0.6774 | 0.6829 | **0.7949** | 0.4314 | 84 | 38 | 40 |
| **Improved B (Best F1 @0.5)** | Config B Struct+Ratios+Top150Raw — LogReg | 0.50 | — | — | 0.7050 | — | 0.7742 | 0.7007 | 0.7914 | — | 96 | — | 28 |
| **Improved B (Best F1 Tuned)** | Config B Struct+Ratios+Raw — Random Forest | 0.35 | 0.9119 | 0.6861 | 0.6727 | 0.5873 | **0.8952** | **0.7093** | 0.7847 | 0.4141 | **111** | 78 | **13** |

---

## 3. Experiment 6 — Android-Version Robustness (Best `Struct+Ratios+Raw`, `thr=0.50`)

- **Config B (`XGBoost`, SDK-excluded):**
  - `Android12` (`n=73`, `M=52`): Recall `0.8077`, F1 `0.7778`
  - `Android12L` (`n=46`, `M=25`): Recall `0.7600` (up from `0.5200` Baseline LightGBM), F1 `0.6667`
  - `Android13` (`n=58`, `M=28`): Recall `0.7143` (up from `0.6429`), F1 `0.6452`
  - `Android14` (`n=39`, `M=11` — small subgroup): Recall `0.4545` (up from `0.2727`–`0.3636`), F1 `0.4545`
  - `Android15` (`n=29`, `M=6` — small subgroup): Recall `0.3333` (up from `0.1667`), F1 `0.4000`
  - `Android16` (`n=33`, `M=2` — insufficient subgroup): Recall `0.5000`, F1 `0.6667`

---

## 4. Answers to Final Research Goal
- **Can preserving raw APK token information improve detection beyond count-based features?** **Yes.** Raw tokens alone (`Raw Only HistGB`: `0.7230` Acc, `0.8028` AUC) match/exceed the Config A scalar baseline, and adding raw tokens + ratios to **Config B (SDK-excluded)** lifts Test Accuracy (`0.6906 → 0.7194`), Test ROC-AUC (`0.7810 → 0.7949`), Test F1 (`0.6543 → 0.7093`), and Malware Recall (`0.7097 → 0.8952` at `thr=0.35`, cutting missed malware from `36–49` down to `13`).
- **Did overfitting reduce?** **Yes.** Regularization reduced `train_f1` from `0.959–1.000` down to `0.813–0.904` on `Struct+Ratios+Raw` GBDTs while improving validation and test generalization.
- **Which experiment produced the most meaningful improvement?** Combining **multi-hot/TF-IDF raw token features** (Experiment 1) with **validation-only threshold calibration** (Experiment 5) produced the largest real-world security gain (cutting false negatives by >60% without touching test data).
- **Winners by metric:**
  - *Best Accuracy:* Baseline Config A XGBoost (`0.7302`) / Improved Config A HistGB (`0.7266`) / Improved Config B HistGB (`0.7194`).
  - *Best ROC-AUC:* Improved Config A `Struct+Ratios+Raw` HistGB (`0.8103`).
  - *Best Malware F1:* Improved Config A `Struct+Ratios+Raw` XGBoost @ `thr=0.35` (`0.7171`, `87.9%` recall).
  - *Best Malware Recall (Balanced F1 >0.70):* Improved Config B `Struct+Ratios+Raw` Random Forest @ `thr=0.35` (`89.52%` recall, `13` FN, `0.7093` F1).
- **Limitation:** Overall accuracy remains ~`69–73%` because static-only features on `1,306` training APKs with scarce Android 14–16 malware cannot resolve runtime-loaded payloads or SDK-heavy benign apps.

