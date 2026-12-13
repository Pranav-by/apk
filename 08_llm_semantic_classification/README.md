# `08_llm_semantic_classification/` — Semantic Evidence & LLM Classification

*(Renamed from `task_7_llm_classification`)*

Builds leakage-free semantic static evidence (`A`–`J`) from finalized CSVs (excluding labels, filenames, hashes, package names, SDK versions, and ML predictions), runs zero-shot classification on the exact 278 untouched ML test APKs using **Qwen 2.5 3B**, **Llama 3.1 8B**, and **Mistral Small 24B (4-bit)**, and performs ML-vs-LLM comparison, voting, over-reaction auditing, and plain-English disagreement analysis.

## Key Files
- Scripts: `build_semantic_evidence.py`, `run_llm_pilot.py`, `run_llm_full_test.py`, `run_stage_gh_analysis.py`, `run_ensemble_and_layman_analysis.py`.
- Inputs: `semantic_evidence.jsonl`, `semantic_evidence_id_mapping.csv`, `semantic_evidence_schema.json`.
- LLM Outputs: `qwen_predictions.jsonl`, `qwen_raw_responses.jsonl`, `llama_predictions.jsonl`, `llama_raw_responses.jsonl`, `task7_outputs_colab/` (Mistral 24B base + retry87).
- Analysis & Reports: `task_7_final_research_report.md`, `disagreement_analysis.md`, `layman_ml_vs_llm_disagreements.md`, `ml_llm_unified_comparison.csv`, `ml_llm_metrics.csv`, `ml_llm_ensemble_metrics.csv`, `llm_hallucination_overreaction_audit.csv`, `ml_llm_confusion_matrices.png`, `ml_llm_metrics_comparison.png`.
- Notebooks: `kaggle_upload/task7_mistral24b_kaggle.ipynb`, `kaggle_upload/task7_mistral24b_retry87.ipynb`.
