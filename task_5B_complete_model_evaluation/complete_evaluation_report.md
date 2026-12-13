# Task 5B — Complete Model Evaluation & Confusion Matrix Report

> **Evaluation Scope:** All 12 saved model/configuration combinations (`6` models × `2` configurations) evaluated on Task 4H `train`, `validation`, and `test` CSVs (already preprocessed; no double-preprocessing, no retraining).  
> **Positive Class:** Malware (`label = 1`) | **Negative Class:** Benign (`label = 0`) | **Primary Threshold:** `0.5` | **Script:** `task_5B_complete_model_evaluation/evaluate_all_models.py`

---

## 1. Key Answers (Test Set, `n=278`: `154` Benign, `124` Malware, `threshold=0.5`)

- **Highest Accuracy:** `XGBoost` (Config A: `0.7302`; Config B: `HistGradientBoosting` `0.6906`).
- **Highest Malware Precision:** `XGBoost` (Config A: `0.7130`; Config B: `HistGradientBoosting` `0.6696`).
- **Highest Malware Recall:** `Logistic Regression` (Config A: `0.7903`; Config B: `0.7097`).
- **Highest F1-Score:** `Logistic Regression` (Config A: `0.7101`; Config B: `0.6543`).
- **Highest ROC-AUC:** `LightGBM` (Config A: `0.8027`; Config B: `Random Forest` `0.7810`).
- **Fewest False Negatives (missed malware):** `Logistic Regression` (`26` FN in Config A, `36` FN in Config B).
- **Most False Negatives:** `HistGradientBoosting` & `LightGBM` in Config B (`49` FN / `39.52%`); `HistGradientBoosting` in Config A (`43` FN / `34.68%`).
- **Fewest False Positives:** `XGBoost` in Config A (`33` FP / `21.43%`); `HistGradientBoosting` in Config B (`37` FP / `24.03%`).
- **Most False Positives:** `Decision Tree` in Config B (`67` FP / `43.51%`); `Logistic Regression` in Config A (`54` FP / `35.06%`).
- **Config A vs Config B:** Config A achieves higher metrics across all 6 models, but relies on `target_sdk_version`/`min_sdk_version` as OS-version skew shortcuts; Config B is the unbiased static baseline.
- **Most Suitable Baseline (Considering Cost of Missing Malware):** **Logistic Regression** provides the lowest malware false-negative rate (`20.97%` A / `29.03%` B) and highest Test F1 (`0.7101` A / `0.6543` B) at `threshold=0.5`, while **Random Forest** (`0.7810` Config B ROC-AUC) and **XGBoost** (`0.7954` Config A ROC-AUC, `0.4512` MCC) provide strong probability ranking for threshold tuning in Task 6.

---

## 2. Rankings (Validation F1 vs Test ROC-AUC)

| Rank | By Validation F1 (Config A) | By Test ROC-AUC (Config A) | By Validation F1 (Config B) | By Test ROC-AUC (Config B) |
|---:|---|---|---|---|
| 1 | XGBoost (`0.6891`) | LightGBM (`0.8027`) | LightGBM (`0.6667`) | Random Forest (`0.7810`) |
| 2 | LightGBM (`0.6611`) | Random Forest (`0.8017`) | XGBoost (`0.6638`) | XGBoost (`0.7657`) |
| 3 | Random Forest (`0.6441`) | XGBoost (`0.7954`) | Random Forest (`0.6581`) | LightGBM (`0.7553`) |
| 4 | Decision Tree (`0.6393`) | Logistic Regression (`0.7922`) | HistGradientBoosting (`0.6161`) | Logistic Regression (`0.7546`) |
| 5 | Logistic Regression (`0.6048`) | HistGradientBoosting (`0.7903`) | Decision Tree (`0.6142`) | HistGradientBoosting (`0.7414`) |
| 6 | HistGradientBoosting (`0.5913`) | Decision Tree (`0.7571`) | Logistic Regression (`0.5975`) | Decision Tree (`0.6952`) |

---

## 3. Complete Test Summary Table (All 6 Models × Both Configurations)

### Configuration A (`101` preprocessed features)
| Model | Val F1 | Acc | Prec | Mal Recall | Ben Recall | F1 | Macro F1 | Wtd F1 | ROC-AUC | PR-AUC | MCC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.6048 | 0.7122 | 0.6447 | **0.7903** | 0.6494 | **0.7101** | 0.7122 | 0.7123 | 0.7922 | 0.7308 | 0.4390 | 100 | 54 | **26** | **98** |
| Decision Tree | 0.6393 | 0.7086 | 0.6693 | 0.6855 | 0.7273 | 0.6773 | 0.7059 | 0.7087 | 0.7571 | 0.6600 | 0.4119 | 112 | 42 | 39 | 85 |
| Random Forest | 0.6441 | 0.7086 | 0.6748 | 0.6694 | 0.7403 | 0.6721 | 0.7045 | 0.7078 | 0.8017 | **0.7741** | 0.4099 | 114 | 40 | 41 | 83 |
| HistGradientBoosting | 0.5913 | 0.7194 | 0.6983 | 0.6532 | 0.7727 | 0.6750 | 0.7133 | 0.7172 | 0.7903 | 0.7426 | 0.4294 | 119 | 35 | 43 | 81 |
| XGBoost | **0.6891** | **0.7302** | **0.7130** | 0.6613 | **0.7857** | 0.6862 | **0.7243** | **0.7281** | 0.7954 | 0.7519 | **0.4512** | **121** | **33** | 42 | 82 |
| LightGBM | 0.6611 | 0.7230 | 0.7009 | 0.6613 | 0.7727 | 0.6805 | 0.7172 | 0.7210 | **0.8027** | 0.7698 | 0.4370 | 119 | 35 | 42 | 82 |

### Configuration B (`99` preprocessed features, SDK-excluded)
| Model | Val F1 | Acc | Prec | Mal Recall | Ben Recall | F1 | Macro F1 | Wtd F1 | ROC-AUC | PR-AUC | MCC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.5975 | 0.6655 | 0.6069 | **0.7097** | 0.6299 | **0.6543** | 0.6648 | 0.6659 | 0.7546 | 0.6837 | 0.3379 | 97 | 57 | **36** | **88** |
| Decision Tree | 0.6142 | 0.6115 | 0.5533 | 0.6694 | 0.5649 | 0.6058 | 0.6114 | 0.6119 | 0.6952 | 0.6205 | 0.2337 | 87 | 67 | 41 | 83 |
| Random Forest | 0.6581 | 0.6871 | 0.6609 | 0.6129 | 0.7468 | 0.6360 | 0.6812 | 0.6858 | **0.7810** | **0.7632** | 0.3630 | 115 | 39 | 48 | 76 |
| HistGradientBoosting | 0.6161 | **0.6906** | **0.6696** | 0.6048 | **0.7597** | 0.6356 | **0.6838** | **0.6886** | 0.7414 | 0.7011 | **0.3695** | **117** | **37** | 49 | 75 |
| XGBoost | 0.6638 | 0.6655 | 0.6183 | 0.6532 | 0.6753 | 0.6353 | 0.6631 | 0.6659 | 0.7657 | 0.7396 | 0.3272 | 104 | 50 | 43 | 81 |
| LightGBM | **0.6667** | 0.6835 | 0.6579 | 0.6048 | 0.7468 | 0.6303 | 0.6772 | 0.6819 | 0.7553 | 0.7279 | 0.3553 | 115 | 39 | 49 | 75 |

