# `02_ml_dataset_construction/` — Leakage-Resistant ML Datasets

*(Renamed from `task_4H_ml_dataset_construction`)*

Builds reproducible, group-aware Train/Validation/Test splits (`1,306 / 279 / 278`, 1,863 usable APKs; 6 failed APKs excluded) using connected components across `sha256`, `package_name`, `raw_cert_sha256`, and `duplicate_group`.

## Key Outputs
- `config_a/` — Standard structured features (SDK features retained).
- `config_b/` — SDK-excluded structured features (`min_sdk_version` and `target_sdk_version` removed).
- `dataset_construction_report.md`, `preprocessing_summary.md`.
- `leakage_verification_report.csv`, `split_distribution_summary.csv`, `duplicate_group_analysis.csv`, `split_config.json`.
