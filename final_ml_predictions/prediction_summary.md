# Task 6C — Prediction Summary (All 1,863 Usable APKs)

- **Locked Model:** `LightGBM` (`Exp A: Config B Structured Only`, `99` SDK-excluded features)
- **Locked Threshold:** `0.325` (selected on `validation.csv` only)
- **Total Predictions:** `1,863` unique APKs (`0` duplicates, `0` missing, `10/10` integrity checks passed)

| Split | Samples | Prediction Method | Accuracy | Malware Recall | Malware F1 | ROC-AUC | TP | TN | FP | FN |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Train (OOF)** | 1,306 | 5-fold `StratifiedGroupKFold` OOF | 0.6409 | 0.7879 | 0.6609 | 0.7434 | 457 | 380 | 346 | 123 |
| **Validation** | 279 | Train-fitted model | 0.7061 | 0.7742 | 0.7123 | 0.7947 | 96 | 101 | 54 | 28 |
| **Test (Untouched)** | 278 | Train-fitted model | 0.6619 | 0.7903 | 0.6759 | 0.7709 | 98 | 86 | 68 | 26 |
| **All Combined** | **1,863** | — | **0.6527** | — | — | — | **651** | **567** | **468** | **177** |

- **Output Files:** `final_ml_predictions_all_1863.csv`, `train_oof_predictions.csv`, `validation_predictions.csv`, `test_predictions_278.csv`.

