# `09_consolidated_llm_analysis/` — Consolidated 278-APK LLM Table

*(Renamed from `FINAL_CONSOLIDATED_ANALYSIS`)*

Single Excel-compatible CSV summarizing **LightGBM**, **Qwen 2.5 3B**, **Llama 3.1 8B**, and **Mistral Small 24B** side-by-side for all 278 test APKs without needing to open separate JSONL files.

## Key File
- `FINAL_CONSOLIDATED_LLM_ANALYSIS.csv` — One row per test APK with `evidence_id`, `actual_label`, `lightgbm_prediction`, `llm_consensus`, `individual_llm_predictions`, `combined_suspicious_features`, `combined_benign_features`, `security_explanation`, `common_suspicious_findings`, `model_specific_findings`, and `evidence_verification_status`.
