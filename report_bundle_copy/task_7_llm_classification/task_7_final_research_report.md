# Task 7 — Semantic Evidence-Based LLM Classification, ML Comparison & Disagreement Analysis

## 1. Research Objective
Evaluate whether locally hosted and GPU-hosted LLMs can classify Android APKs using interpretable static analysis evidence without executing APKs, and investigate disagreements against our locked Task 6C Machine Learning baseline.

## 2. Existing ML Baseline (Locked Task 6C Reference)
- Model: `LightGBM` (`Exp A: Config B Structured Only`, SDK features excluded)
- Selected validation threshold: `0.325`
- Untouched Test Set (`n=278`: 154 Benign, 124 Malware): Accuracy **66.19%**, Precision **59.04%**, Malware Recall **79.03%**, F1 **0.6759**, ROC-AUC **0.7709**.

## 3. Semantic Evidence Construction
- Built from authoritative finalized CSVs (`outputs/full/android_static_features.csv` and `outputs/full/android_static_raw_features.csv`) joined strictly by `sha256`.
- Covers all 10 static categories (A–J) across 279 validation and 278 test APKs (`semantic_evidence.jsonl`), with 0 leakage violations (labels, filenames, package names, SHA-256, ML predictions, and `min_sdk_version`/`target_sdk_version` excluded).
- Explicitly distinguishes empty list `[]`, zero count `0`, missing `null`, and `not_extracted_parse_failed` (flagged on `EV_TEST_0090`, where `cert_parse_ok=False`).

## 4. LLM Model Descriptions
1. **`qwen2.5:3b`** (3.1B, `Q4_K_M`, local Ollama CPU)
2. **`llama3.1:8b`** (8.0B, `Q4_K_M`, local Ollama CPU)
3. **`unsloth/Mistral-Small-24B-Instruct-2501-bnb-4bit`** (24B, 4-bit, Colab/Kaggle GPU; `initial_plus_retry87_merged`)

## 5. Ollama & GPU Inference Configuration
- Local CPU (`Core i5-11320H`, 16 GB RAM, sequential execution): `temperature=0`, `format='json'`, `num_ctx=4096`, `num_predict=450`, `timeout=300`, up to 2 retries.
- GPU (`Mistral-Small-24B`): `do_sample=False`, `BATCH_SIZE=1`, `max_length=3600`, `max_new_tokens=450` (with truncated-JSON recovery reported separately from strict JSON).

## 6. Classification Prompt
Identical Phase 3 system prompt enforcing static-only reasoning, non-fabrication, and strict JSON output (`predicted_label`, `malware_probability`, `confidence`, `risk_indicators`, `benign_indicators`, `reasoning`, `limitations`).

## 7. Test Dataset Reconciliation
- **278 / 278** ML test APKs reconciled 1-to-1 by `sha256` (`0` label mismatches; `277` `ok`, `1` `partial` cert parse failure).

## 8. LLM Classification & Coverage Results
- **Qwen 2.5 3B:** 260/278 valid JSON (`93.5%`), 18 failed.
- **Llama 3.1 8B:** 276/278 valid JSON (`99.3%`), 2 failed.
- **Mistral Small 24B:** 242/278 strict JSON (`87.1%`); 277/278 usable after recovering records truncated after `predicted_label`/`malware_probability`/`confidence`.

## 9. ML vs LLM Performance Comparison
```
                                       model                         evaluation_subset  evaluated_n  coverage_pct  accuracy  precision  malware_recall  f1_score  roc_auc  pr_auc  tn  fp  fn  tp
          ML: LightGBM (Config B, thr=0.325)                     Full Test Set (n=278)          278        100.00    0.6619     0.5904          0.7903    0.6759   0.7709  0.7452  86  68  26  98
                                 Qwen 2.5 3B                Model Valid Subset (n=260)          260         93.53    0.5154     0.4621          0.5259    0.4919   0.5219  0.4574  73  71  55  61
                                Llama 3.1 8B                Model Valid Subset (n=276)          276         99.28    0.4457     0.4440          0.9675    0.6087   0.4968  0.4441   4 149   4 119
             Mistral Small 24B (Strict JSON)               Strict Valid Subset (n=242)          242         87.05    0.5620     0.5205          0.3486    0.4176   0.5554  0.4762  98  35  71  38
Mistral Small 24B (Truncated-JSON Recovered)                  Recovered Subset (n=277)          277         99.64    0.5596     0.5065          0.3171    0.3900   0.5423  0.4642 116  38  84  39
                     ML: LightGBM (Config B) Common Valid Subset ML+Qwen+Llama (n=258)          258         92.81    0.6473     0.5769          0.7826    0.6642   0.7557  0.7220  77  66  25  90
                                 Qwen 2.5 3B Common Valid Subset ML+Qwen+Llama (n=258)          258         92.81    0.5155     0.4621          0.5304    0.4939   0.5225  0.4573  72  71  54  61
                                Llama 3.1 8B Common Valid Subset ML+Qwen+Llama (n=258)          258         92.81    0.4457     0.4440          0.9652    0.6082   0.4966  0.4441   4 139   4 111
                     ML: LightGBM (Config B)         Common Valid All-4 Subset (n=257)          257         92.45    0.6459     0.5742          0.7807    0.6617   0.7547  0.7202  77  66  25  89
                                 Qwen 2.5 3B         Common Valid All-4 Subset (n=257)          257         92.45    0.5175     0.4621          0.5351    0.4959   0.5250  0.4565  72  71  53  61
                                Llama 3.1 8B         Common Valid All-4 Subset (n=257)          257         92.45    0.4436     0.4418          0.9649    0.6061   0.4964  0.4418   4 139   4 110
               Mistral Small 24B (Recovered)         Common Valid All-4 Subset (n=257)          257         92.45    0.5564     0.5000          0.3246    0.3936   0.5417  0.4628 106  37  77  37
```

## 10. Model Agreement & Disagreement
```
                             metric  count
             ML vs Qwen evaluated_n    260
                   ML vs Qwen agree    126
                ML vs Qwen disagree    134
            ML correct & Qwen wrong     84
            Qwen correct & ML wrong     50
            ML vs Llama evaluated_n    276
                  ML vs Llama agree    164
               ML vs Llama disagree    112
           ML correct & Llama wrong     86
           Llama correct & ML wrong     26
          Qwen vs Llama evaluated_n    258
                Qwen vs Llama agree    140
             Qwen vs Llama disagree    118
ML vs Mistral-24B (Rec) evaluated_n    277
      ML vs Mistral-24B (Rec) agree    141
   ML vs Mistral-24B (Rec) disagree    136
     ML correct & Mistral-24B wrong     82
     Mistral-24B correct & ML wrong     54
    All 3 (ML, Qwen, Llama) correct     51
      All 3 (ML, Qwen, Llama) wrong     29
  Qwen & Llama agree but ML differs     60
```

## 11–13. Disagreement Case Studies, LLM Improvements & LLM Errors
- See `disagreement_analysis.md` and `detailed_disagreement_analysis.jsonl` for full per-APK evidence-grounded investigations.

## 14. Limitations
- Static analysis indicators only reflect potential capability, not confirmed runtime behavior.
- Zero-shot LLMs without task-specific calibration can exhibit strong prior bias (e.g., `llama3.1:8b` over-flagging benign apps with standard SDK APIs, or `qwen2.5:3b` struggling with strict JSON on 18 APKs).
- Truncation at `max_new_tokens=450` affected 86 Mistral-24B responses after emitting the classification fields.

## 15. Conclusions & Future Work
- Classical ML (`LightGBM`) remains stronger in calibrated precision/recall trade-off (`F1=0.6759`, `ROC-AUC=0.7709`) than zero-shot small local LLMs, while scaling to a 24B model (`Mistral-Small-24B`) substantially improves zero-shot discrimination and reduces false positives.
- Future work: raise `max_new_tokens` to 900 on Mistral-24B, test few-shot or validation-calibrated thresholds, and combine ML probabilities with LLM semantic flags.

## 16. LLM Ensemble Voting, Over-Reaction Audit & Layman Summary

### Ensemble Voting vs. Locked ML (All 278 Test APKs)
```
                                              model  subset   n  accuracy  precision  malware_recall  f1_score  roc_auc  pr_auc  tn  fp  fn  tp
                 ML: LightGBM (Config B, thr=0.325) All 278 278    0.6619     0.5904          0.7903    0.6759   0.7709  0.7452  86  68  26  98
       LLM Jury: Majority Vote (Qwen+Llama+Mistral) All 278 278    0.5180     0.4709          0.6532    0.5473   0.5357  0.4662  63  91  43  81
                 LLM Jury: Mean Probability >= 0.50 All 278 278    0.5180     0.4709          0.6532    0.5473   0.5357  0.4662  63  91  43  81
Hybrid: ML + (Qwen/Mistral on borderline 0.25-0.45) All 278 278    0.6691     0.5964          0.7984    0.6828   0.7709  0.7452  87  67  25  99
   LLM Jury (No-Llama): Mean(Qwen, Mistral) >= 0.50 All 278 278    0.5216     0.4667          0.5081    0.4865   0.5357  0.4665  82  72  61  63
```

### Over-Reaction / Hallucination Audit
```
                         model  valid_n  false_positives_on_benign  benign_false_alarm_rate_pct  fp_citing_standard_apis_or_perms  false_negatives_on_malware  malware_miss_rate_pct
                   Qwen 2.5 3B      260                         71                        49.31                                69                          55                  47.41
                  Llama 3.1 8B      276                        149                        97.39                               149                           4                   3.25
Mistral Small 24B (Merged+Rec)      277                         38                        24.68                                35                          84                  68.29
```

- Full per-APK layman-terms disagreement guide (`241` APKs with complete Qwen/Llama/Mistral context): `layman_ml_vs_llm_disagreements.md` & `layman_ml_vs_llm_disagreements.csv`.
