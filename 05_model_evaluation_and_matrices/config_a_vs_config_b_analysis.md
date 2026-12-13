# Config A vs Config B Analysis (Task 5B)

- **Overall Delta (Config A minus Config B on Test):**
  - Test F1 drops by `0.0361` to `0.0715` across all 6 models when removing `min_sdk_version` and `target_sdk_version`.
  - Test ROC-AUC drops by `0.0207` (`Random Forest`) to `0.0619` (`Decision Tree`).
  - Test MCC drops across all 6 models (e.g., `XGBoost` `0.4512 → 0.3272`; `Random Forest` `0.4099 → 0.3630`).
- **Interpretation:** Config A appears stronger on aggregate test metrics because `target_sdk_version` acts as an Android 12–16 sampling-skew proxy. Config B (`99` features) reflects true static capability/code separation without SDK shortcuts.

