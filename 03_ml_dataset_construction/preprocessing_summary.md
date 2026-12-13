# Preprocessing Summary (Task 4H)

- **Fit Scope:** All imputers are fit strictly on `train` (`1,306` samples) and applied via `.transform()` to `validation` (`279`) and `test` (`278`).
- **Numerical Features:** `SimpleImputer(strategy="median", add_indicator=True)` preserves genuine `0`s while imputing failed/omitted values (`NaN`) with the training median and adding `missingindicator_<col>` binary flags.
- **Boolean Features:** `SimpleImputer(strategy="most_frequent", add_indicator=True)` preserves `0`/`1` values and flags omitted manifest attributes (`allow_backup_explicit`, `uses_cleartext_traffic_explicit`) via `missingindicator_*`.
- **Scaling:** Not applied globally; tree-based baselines do not require scaling, and linear/neural baselines should apply `StandardScaler` / `RobustScaler` inside their own training-fold `sklearn.pipeline.Pipeline`.
- **Raw Features:** The `19` raw columns in `outputs/full/android_static_raw_features.csv` are **not** concatenated here; any future TF-IDF / `CountVectorizer` encoding must be fit strictly on `train` sample IDs.
- **Serialized Objects:** `config_a/preprocessor.joblib` (`65 → 101` features) and `config_b/preprocessor.joblib` (`63 → 99` features).

