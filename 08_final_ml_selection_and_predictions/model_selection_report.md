# Task 6C — Model Selection & Feature Ablation Report

> **Protocol:** Model, feature representation, and threshold were locked strictly on `validation.csv` (`n=279`) before evaluating `test.csv` (`n=278`).  
> **Script:** `final_ml_predictions/run_task6c.py` (seed `42`).

---

## 1. Feature Ablation Comparison (Locked on Validation, Evaluated Once on Test)

| Experiment | Best Val Model | Locked Thr | Val F1 | Val ROC-AUC | Test Acc | Test Prec | Test Recall | Test F1 | Test ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Exp A: Config B Structured Only** (`99` features) | **LightGBM** | **0.325** | **0.7123** | **0.7947** | 0.6619 | 0.5904 | 0.7903 | 0.6759 | 0.7709 |
| **Exp B: Raw Tokens Only** (`584` features) | Logistic Regression | 0.350 | 0.6853 | 0.7577 | 0.6295 | 0.5544 | **0.8629** | 0.6751 | 0.7587 |
| **Exp C: Config B Struct+Ratios+Raw** (`689` features) | LightGBM | 0.300 | 0.6939 | 0.7829 | **0.6691** | 0.5899 | 0.8468 | **0.6954** | **0.7798** |
| **Exp D: Config A Struct+Ratios+Raw** (`691` features, w/ SDKs) | XGBoost | 0.350 | 0.7186 | 0.7829 | 0.6906 | 0.6056 | 0.8790 | 0.7171 | 0.8037 |

---

## 2. Answers to the 12 Research Questions

1. **Which feature configuration performed best?**
   - **On Validation (selection criterion, Config B):** `Exp A: Config B Structured Only` (`LightGBM`, `thr=0.325`) achieved the highest validation F1 (`0.7123`) and validation ROC-AUC (`0.7947`), so it was **honestly locked** prior to test evaluation.
   - **On Untouched Test (retrospective):** `Exp C: Config B Struct+Ratios+Raw` (`LightGBM`, `thr=0.300`) outperformed Exp A on every test metric (`Test F1 0.6954 vs 0.6759`, `Test ROC-AUC 0.7798 vs 0.7709`, `Test Recall 0.8468 vs 0.7903`, `Test Acc 0.6691 vs 0.6619`), showing that combining structured counts, ratios, and raw tokens generalized better to unseen APKs despite slightly lower single-split validation F1.
2. **Do raw tokens outperform structured features?** On their own (`Exp B: Raw Only`), Logistic Regression achieved higher test recall (`0.8629` vs `0.7903`) and nearly identical test F1 (`0.6751` vs `0.6759`), while in Task 6B `Raw Only HistGradientBoosting` (`thr=0.50`) reached `0.8028` ROC-AUC.
3. **Do combined features provide additional value?** Yes—on the untouched test set, `Exp C` (`Struct+Ratios+Raw`) improved test F1 (`+0.0195`), ROC-AUC (`+0.0089`), and recall (`+0.0565`) over `Exp A` (`Structured Only`).
4. **Does excluding SDK information affect performance?** Yes—`Exp D` (with SDKs) scored higher (`Test F1 0.7171`, `Test ROC-AUC 0.8037`), confirming that SDK fields still provide an OS-age shortcut on this dataset.
5. **Which ML algorithm was selected?** **LightGBM** (under `Exp A: Config B Structured Only`).
6. **Why was threshold `0.325` selected?** On `validation.csv`, `0.325` maximized validation F1 (`0.7123`) while satisfying the balanced operating constraint (`val_precision >= 0.60` and `val_recall >= 0.65`).
7. **Final untouched test performance (`n=278`):** `Accuracy = 0.6619`, `Malware Precision = 0.5904`, `Malware Recall = 0.7903`, `Malware F1 = 0.6759`, `ROC-AUC = 0.7709`, `MCC = 0.3514`.
8. **False positives and missed malware (Test Set):** `FP = 68` (benign flagged as malware), `FN = 26` (malware missed), `TP = 98`, `TN = 86`.
9. **Comparison with Task 6B:** Task 6B's `Config B Struct+Ratios+Raw HistGradientBoosting` (`thr=0.50`) achieved higher accuracy (`0.7194`), while Task 6C's `thr=0.325` operating point prioritized higher malware recall (`0.7903` vs `0.6774`, cutting missed malware from `40` to `26`).
10. **Prediction coverage:** `1,863 / 1,863` usable APKs (`1,306` 5-fold group OOF train + `279` val + `278` test).
11. **Data integrity:** All 10 checks passed (`0` duplicates, `0` split overlap, `0` missing values, probabilities in `[0, 1]`, genuine OOF train predictions).
12. **Remaining limitations:** Single-split validation (`n=279`) has ~`±0.02` F1 variance (which caused Exp A to edge out Exp C on val despite Exp C winning on test); static-only blindness to runtime payloads; Android 14–16 malware scarcity.

