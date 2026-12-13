# Android Malware Detection — Static Analysis, ML & LLM Explainability

Static-analysis-only Android malware detection pipeline combining structured/raw APK feature extraction, leakage-resistant ML modeling, SHAP interpretability, and semantic evidence-based LLM evaluation (**Qwen 2.5 3B**, **Llama 3.1 8B**, **Mistral Small 24B**) on **1,863 usable APKs** (`1,035` Benign, `828` Malware; `278` untouched test APKs).

> **Note:** Raw APKs, CIC datasets, secrets (`.env`), and large extraction outputs (`b/`, `m/`, `datasets/`, `APK_Expanded_Dataset/`, `outputs/`) are intentionally excluded via `.gitignore`. Archived historical scripts inside numbered folders retain references to their original `task_*` paths prior to cleanup renaming.

## Repository Structure

| Folder / File | Description |
|---|---|
| `src/` | Core static feature extraction, inventory, recovery, and validation code. |
| `tests/` | Automated unit and integration tests (`pytest`). |
| `documentation/` | Feature dictionary (`feature_dictionary.csv`) and log backup. |
| `01_feature_quality_audit/` | Feature audit, missingness, duplicate hashes, and SDK bias analysis (Task 4G). |
| `02_ml_dataset_construction/` | Leakage-resistant connected-component splits & preprocessing (Task 4H). |
| `03_baseline_ml_models/` | 6 baseline ML models (Config A & B) and SHAP importance (Task 5). |
| `04_model_evaluation_and_matrices/` | Complete metrics, confusion matrices, ROC & PR curves (Task 5B). |
| `05_accuracy_root_cause_analysis/` | Root-cause analysis of ~61–73% baseline accuracy (Task 6A). |
| `06_feature_engineering_and_tuning/` | Raw token features, ratios, regularization, and tuning (Task 6B). |
| `07_final_ml_selection_and_predictions/` | Feature ablation, locked LightGBM (`thr=0.325`), and all-1,863 OOF predictions (Task 6C). |
| `08_llm_semantic_classification/` | Semantic evidence (`A`–`J`), Qwen/Llama/Mistral runs, voting, and disagreements (Task 7). |
| `09_consolidated_llm_analysis/` | Single Excel-ready CSV consolidating all 3 LLMs for all 278 test APKs. |
| `FINAL_LLM_EXPLAINABILITY_REPORT.md` | Guide-ready explainability report comparing SHAP, LightGBM, and all 3 LLMs. |
| `report.md` | Master chronological project report (Sections 1–15). |
