# `01_feature_quality_audit/` — Feature Quality & Bias Audit

*(Renamed from `task_4G_feature_quality_audit`)*

Audits the 1,869 extracted APK samples (69 structured features, 19 raw fields) for missing values, duplicate/cross-class certificate hashes, feature correlations, and Android version sampling bias (`min_sdk_version` / `target_sdk_version`).

## Key Outputs
- `feature_quality_audit_report.md` — Full audit findings.
- `dataset_integrity_summary.csv`, `missing_value_report.csv`, `android_version_class_distribution.csv`, `data_leakage_risk_report.csv`.
- Charts: `android_version_distribution.png`, `class_distribution_top_features.png`, `feature_correlation_heatmap.png`, `missing_values_chart.png`.
