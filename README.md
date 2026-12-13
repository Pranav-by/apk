# Static Android Malware Detection Research Project

Static-analysis-only Android malware detection pipeline using `androguard 4.1.4` and lightweight binary DEX parsing over benign (`b/`) and malware (`m/`) APK collections, alongside the `CCCS-CIC-AndMal-2020` reference dataset.

## Project Structure

- `b/` — Benign APKs (`Android12`–`Android16`, untouched)
- `m/` — Malware APKs (`Android12`–`Android16`, untouched)
- `datasets/` — `CCCS-CIC-AndMal-2020` reference CSVs (untouched)
- `src/` — Inventory, static feature extractors, aggregator, validator, and ML builder
- `tests/` — Unit and integration tests (`python3 -m unittest discover -s tests`)
- `outputs/` — Generated inventory, validation, and feature CSVs
- `logs/` — Execution logs
- `documentation/` — Feature dictionary (`feature_dictionary.csv`)
- `report.md` — Ongoing technical and verification report

## Safety Rules

- Static analysis only. Never install or execute APKs.
- Original datasets (`b/`, `m/`, `datasets/`) are read-only.

