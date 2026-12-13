# Reproducibility Notes (Task 5)

- **Command:** `python3 task_5_baseline_ml_experiments/run_baseline_experiments.py`
- **Random Seed:** `42` across all estimators, permutation importance, and early stopping.
- **Environment:** Python `3.12.3`, `scikit-learn 1.9.1`, `xgboost 3.4.1`, `lightgbm 4.7.0`, `shap 0.54.1`, `pandas 3.0.6`, `numpy 2.5.3`, `joblib 1.6.0`, `matplotlib 3.11.2`.
- **Leakage Controls:** Strictly consumed Task 4H `train.csv` / `validation.csv` / `test.csv`; hyperparameter selection used `validation.csv` F1 only; `test.csv` was evaluated once per selected model.
