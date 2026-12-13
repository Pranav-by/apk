# Task 5 — Baseline Machine Learning Experiment Report (All 6 Models)

> **Datasets:** `task_4H_ml_dataset_construction/config_a/` (65 original → 101 preprocessed features) and `config_b/` (63 original → 99 preprocessed features).  
> **Splits:** Train `1,306`, Validation `279`, Test `278` (group-disjoint, zero leakage).  
> **Script:** `task_5_baseline_ml_experiments/run_baseline_experiments.py` (seed `42`).

---

## 1. Model Comparison Summary (Validation-Selected Models Evaluated Once on Test)

| Model | Status | Config A Val F1 | Config A Test F1 | Config A Test ROC-AUC | Config B Val F1 | Config B Test F1 | Config B Test ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|
| **Logistic Regression** | Completed | 0.6048 | **0.7101** | 0.7922 | 0.5975 | **0.6543** | 0.7546 |
| **Decision Tree** | Completed | 0.6393 | 0.6773 | 0.7571 | 0.6142 | 0.6058 | 0.6952 |
| **Random Forest** | Completed | 0.6441 | 0.6721 | 0.8017 | 0.6581 | 0.6360 | **0.7810** |
| **HistGradientBoosting (sklearn)** | Completed | 0.5913 | 0.6750 | 0.7903 | 0.6161 | 0.6356 | 0.7414 |
| **XGBoost** | **Best Val F1 (Config A)** | **0.6891** | 0.6862 | 0.7954 | 0.6638 | 0.6353 | 0.7657 |
| **LightGBM** | **Best Val F1 (Config B)** | 0.6611 | 0.6805 | **0.8027** | **0.6667** | 0.6303 | 0.7553 |

---

## 2. Full Test Metrics (Config A vs Config B)

### Configuration A (Standard Structured Features)
| Model | Accuracy | Precision | Recall | F1 | Specificity | Balanced Acc | ROC-AUC | PR-AUC | TP | TN | FP | FN | FPR | FNR | Train Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.7122 | 0.6447 | **0.7903** | **0.7101** | 0.6494 | 0.7198 | 0.7922 | 0.7308 | 98 | 100 | 54 | 26 | 0.3506 | **0.2097** | 0.0136 |
| Decision Tree | 0.7086 | 0.6693 | 0.6855 | 0.6773 | 0.7273 | 0.7064 | 0.7571 | 0.6600 | 85 | 112 | 42 | 39 | 0.2727 | 0.3145 | 0.0284 |
| Random Forest | 0.7086 | 0.6748 | 0.6694 | 0.6721 | 0.7403 | 0.7048 | 0.8017 | **0.7741** | 83 | 114 | 40 | 41 | 0.2597 | 0.3306 | 0.4223 |
| HistGradientBoosting | 0.7194 | 0.6983 | 0.6532 | 0.6750 | 0.7727 | 0.7130 | 0.7903 | 0.7426 | 81 | 119 | 35 | 43 | 0.2273 | 0.3468 | 0.2456 |
| XGBoost | **0.7302** | **0.7130** | 0.6613 | 0.6862 | **0.7857** | **0.7235** | 0.7954 | 0.7519 | 82 | 121 | 33 | 42 | **0.2143** | 0.3387 | 0.2283 |
| LightGBM | 0.7230 | 0.7009 | 0.6613 | 0.6805 | 0.7727 | 0.7170 | **0.8027** | 0.7698 | 82 | 119 | 35 | 42 | 0.2273 | 0.3387 | 0.0942 |

### Configuration B (SDK-Excluded Features)
| Model | Accuracy | Precision | Recall | F1 | Specificity | Balanced Acc | ROC-AUC | PR-AUC | TP | TN | FP | FN | FPR | FNR | Train Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.6655 | 0.6069 | **0.7097** | **0.6543** | 0.6299 | 0.6698 | 0.7546 | 0.6837 | 88 | 97 | 57 | 36 | 0.3701 | **0.2903** | 0.0135 |
| Decision Tree | 0.6115 | 0.5533 | 0.6694 | 0.6058 | 0.5649 | 0.6171 | 0.6952 | 0.6205 | 83 | 87 | 67 | 41 | 0.4351 | 0.3306 | 0.0246 |
| Random Forest | 0.6871 | 0.6609 | 0.6129 | 0.6360 | 0.7468 | 0.6798 | **0.7810** | **0.7632** | 76 | 115 | 39 | 48 | 0.2532 | 0.3871 | 0.3161 |
| HistGradientBoosting | **0.6906** | **0.6696** | 0.6048 | 0.6356 | **0.7597** | **0.6823** | 0.7414 | 0.7011 | 75 | 117 | 37 | 49 | **0.2403** | 0.3952 | 0.1105 |
| XGBoost | 0.6655 | 0.6183 | 0.6532 | 0.6353 | 0.6753 | 0.6643 | 0.7657 | 0.7396 | 81 | 104 | 50 | 43 | 0.3247 | 0.3468 | 0.2353 |
| LightGBM | 0.6835 | 0.6579 | 0.6048 | 0.6303 | 0.7468 | 0.6758 | 0.7553 | 0.7279 | 75 | 115 | 39 | 49 | 0.2532 | 0.3952 | 0.1067 |

---

## 3. Answers to the 9 Research Questions

1. **Can our 65 structured features distinguish benign and malicious APKs?** Yes, moderately above chance (`ROC-AUC 0.7810–0.8027`, `F1 0.6303–0.7101`), though scalar counts alone leave clear room for improvement.
2. **Which baseline algorithm performs best?** By validation F1, **XGBoost** (`0.6891` Val F1, `0.7302` Test Acc, `0.7954` Test AUC) leads in Config A and **LightGBM** (`0.6667` Val F1) leads in Config B; **Random Forest** achieves the highest Config B Test ROC-AUC (`0.7810`), while **Logistic Regression** achieves the highest Test F1 (`0.7101` A / `0.6543` B) and lowest FNR (`20.97%` A / `29.03%` B).
3. **Does removing Android SDK features change performance?** Yes—every model drops in Test ROC-AUC and Test F1 in Config B, because SHAP confirms `target_sdk_version` (`0.6568` mean |SHAP|) is >2× any other feature in Config A.
4. **Which features contribute most?** Config A is dominated by `target_sdk_version` (`0.6568` SHAP) and `min_sdk_version` (`0.1661`); Config B surfaces genuine static signals (`api_ref_telephony_count`, `apk_size_bytes`, `signed_v1`, `num_declared_permissions`, `api_ref_accessibility_count`, `api_ref_network_count`, `num_metadata`, `num_native_libs`, `api_ref_reflection_count`).
5. **Are malware false negatives particularly high?** Yes—at threshold `0.5`, tree ensembles miss `33.1%–39.5%` of test malware (`41–49` of `124`); Logistic Regression lowers FNR to `20.97%` (A) / `29.03%` (B).
6. **Does performance vary across Android versions?** Yes—XGBoost (Config A) / LightGBM (Config B) recall is `0.8077` / `0.7500` on `Android12` (`52` malware), dropping to `0.3636` / `0.2727` on `Android14` (`11` malware) and `0.1667` on `Android15` (`6` malware).
7. **Is there evidence of overfitting?** Yes—all tree ensembles reach `train_f1` `0.948–1.000` vs `val_f1` `0.644–0.689`; Logistic Regression (`C=0.01`) does not overfit (`train_f1 0.679` vs `test_f1 0.7101`).
8. **Major limitations:** Small sample size (`1,863` usable APKs), Android 14–16 malware scarcity, and scalar-only features without raw token vectorization.
9. **Which model to select for further experimentation?** **XGBoost**, **LightGBM**, **Random Forest**, and **Logistic Regression**, combined with train-only TF-IDF/BoW encoding of raw token lists (`raw_permissions`, `raw_intent_actions`, `raw_api_references`) and threshold calibration in Task 6.
