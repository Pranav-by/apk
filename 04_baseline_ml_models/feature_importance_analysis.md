# Feature Importance & Interpretability Analysis (Task 5)

- **Methods used:** Random Forest Gini impurity importance, Validation-set Permutation Importance (`scoring="f1"`, `n_repeats=15`), and **SHAP `TreeExplainer`** (`shap 0.54.1`) on the best tree model per configuration (**XGBoost** for Config A, **LightGBM** for Config B).
- **Config A (XGBoost SHAP + RF Permutation):**
  - `target_sdk_version` (`0.6568` mean |SHAP|) is **more than 2× higher** than any other feature, followed by `api_ref_telephony_count` (`0.3255`), `min_sdk_version` (`0.1661`), `num_native_libs` (`0.1573`), `num_total_zip_files` (`0.1493`), `apk_size_bytes` (`0.1480`), `num_permissions` (`0.1360`), and `api_ref_accessibility_count` (`0.1296`).
- **Config B (LightGBM SHAP + RF Permutation, SDK-excluded):**
  - Top SHAP features shift to genuine static signals: `api_ref_telephony_count` (`0.3587`), `apk_size_bytes` (`0.2705`), `signed_v1` (`0.2542`), `num_declared_permissions` (`0.2313`), `api_ref_accessibility_count` (`0.2259`), `api_ref_network_count` (`0.2102`), `num_metadata` (`0.1823`), `num_native_libs` (`0.1817`), `num_pictures` (`0.1750`), `num_services` (`0.1534`), and `api_ref_reflection_count` (`0.1502`).
- **Caution:** `signed_v1` (`0.2542` SHAP in Config B) correlates with older Android builds; SHAP and permutation importance measure model reliance, not causal proof of maliciousness.
