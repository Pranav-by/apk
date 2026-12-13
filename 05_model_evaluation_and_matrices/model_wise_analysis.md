# Model-Wise Analysis (Task 5B)

1. **Logistic Regression:** Linear baseline with `C=0.01, class_weight="balanced"`. Delivers the highest malware recall (`79.03%` Config A, `70.97%` Config B) and highest Test F1 (`0.7101` A, `0.6543` B) with minimal overfitting, at the cost of higher false positives (`54` A, `57` B).
2. **Decision Tree:** Simple nonlinear rules (`max_depth=12`). Weakest generalization in Config B (`0.6952` ROC-AUC, `67` FP, `0.2337` MCC).
3. **Random Forest:** Strongest ranking in Config B (`0.7810` ROC-AUC, `0.7632` PR-AUC) and #2 in Config A (`0.8017` ROC-AUC, `0.7741` PR-AUC). Conservative at `threshold=0.5` (`41` FN in A, `48` FN in B).
4. **HistGradientBoosting (sklearn):** Highest Config B accuracy (`0.6906`) and specificity (`0.7597`), but highest FNR (`34.68%` A, `39.52%` B).
5. **XGBoost:** Best Config A validation F1 (`0.6891`), Test Accuracy (`0.7302`), Precision (`0.7130`), and MCC (`0.4512`), with fewest Config A false positives (`33`).
6. **LightGBM:** Highest Config A Test ROC-AUC (`0.8027`) and best Config B validation F1 (`0.6667`), though Test F1 in Config B (`0.6303`) is conservative at `threshold=0.5` (`49` FN).

