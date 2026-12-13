# `01_feature_extraction/` — Static Feature Extraction & Pipeline Code

*(Renamed from `src/`)*

Core Python source code for APK inventory, static feature extraction, timeout recovery, validation, and ML/audit utilities.

## Key Files & Subfolders
- `config.py` — Rules and constants (`DANGEROUS_PERMISSIONS`, `API_REF_GROUPS`, excluded columns).
- `inventory.py` — APK hashing (`sha256`), duplicate detection, and dataset inventory builder.
- `run_full.py` — Main multiprocessing static feature extraction runner.
- `recover_timeouts.py` / `finalize_full.py` — Post-timeout recovery and merging into finalized CSVs.
- `validator.py` / `aggregator.py` / `ml_builder.py` — Output validation and aggregation.
- `audit_feature_quality.py` / `run_task6b.py` — Feature audit and Task 6B experiment scripts.
- `extractors/` — Modular extractors (`metadata.py`, `manifest.py`, `dex_structure.py`, `api_refs.py`, `network.py`, `certificate.py`, `native_embedded.py`, `media.py`).
- `dataset_expansion/` — Dataset expansion utilities (AndroZoo client, deduplication, manifest parsing).
