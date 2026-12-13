# Error & Android-Version Generalization Analysis (Task 5)

## 1. False Negatives & False Positives (Test Set, n=278: 154 Benign, 124 Malware)
- At the default `0.5` probability threshold, `XGBoost` (Config A) achieves `FP=33`, `FN=42` (`FPR=21.43%`, `FNR=33.87%`); `LightGBM` (Config B) achieves `FP=39`, `FN=49` (`FPR=25.32%`, `FNR=39.52%`).
- `Logistic Regression (C=0.01, balanced)` achieves the lowest FNR (`20.97%` Config A, `29.03%` Config B) at higher FPR (`35.06%` A, `37.01%` B).

## 2. Android-Version Breakdown (Best Val Models: XGBoost [Config A] & LightGBM [Config B])
| Version | Test Samples (B / M) | Config A XGBoost Recall (F1) | Config B LightGBM Recall (F1) | Reliability Note |
|---|---:|---:|---:|---|
| `Android12` | 73 (21 / 52) | 0.8077 (0.7706) | 0.7500 (0.7723) | Adequate sample |
| `Android12L` | 46 (21 / 25) | 0.5600 (0.6222) | 0.5200 (0.5778) | Adequate sample |
| `Android13` | 58 (30 / 28) | 0.7143 (0.6780) | 0.6429 (0.6207) | Adequate sample |
| `Android14` | 39 (28 / 11) | 0.3636 (0.5000) | 0.2727 (0.3333) | **Low malware sample (11)** |
| `Android15` | 29 (23 / 6) | 0.1667 (0.2857) | 0.1667 (0.2222) | **Low malware sample (6)** |
| `Android16` | 33 (31 / 2) | 0.5000 (0.6667) | 0.5000 (0.2857) | **Insufficient malware sample (2)** |

**Conclusion:** Malware recall drops sharply on `Android14`–`Android16` where training/test malware samples are scarce.
