# `07_final_ml_selection_and_predictions/` — Final ML Selection & 1,863-APK Predictions

*(Renamed from `final_ml_predictions`)*

Runs feature ablation (`Exp A` Structured Only, `Exp B` Raw Only, `Exp C` Config B Struct+Ratios+Raw, `Exp D` Config A Struct+Ratios+Raw), locks the validation-selected reference model (**LightGBM**, Config B Structured Only, threshold `0.325`), evaluates once on the 278 untouched test APKs, and generates genuine 5-fold group-aware OOF train + val + test predictions for all 1,863 usable APKs.

## Key Outputs
- `test_predictions_278.csv` — Locked ML baseline predictions used in Task 7 LLM comparison.
- `final_ml_predictions_all_1863.csv`, `train_oof_predictions.csv`, `validation_predictions.csv`.
- `model_selection_report.md`, `prediction_summary.md`, `test_classification_report.txt`.
- `feature_ablation_comparison.csv`, `model_comparison.csv`, `reproducibility_config.json`.
- Plots: `test_confusion_matrix.png`, `feature_importance.png`.
