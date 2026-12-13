"""Task 4D: ML-safe dataset builder (excludes identifiers/audit fields; train-only vocabulary fitting)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from src.config import ML_EXCLUDED_COLUMNS


def build_ml_base_features(master_csv: Path, ml_csv: Path) -> pd.DataFrame:
    """Create ML-safe scalar feature CSV excluding identifiers, hashes, and OS/SDK audit columns.

    High-cardinality raw token lists (permissions, intent actions, APIs) are NOT globally
    vectorized here; they must be fit strictly on training folds using scikit-learn
    CountVectorizer/MultiLabelBinarizer inside the training pipeline to prevent leakage.
    """
    df = pd.read_csv(master_csv)
    keep_cols = [c for c in df.columns if c not in ML_EXCLUDED_COLUMNS]
    ml_df = df[keep_cols].copy()

    # Convert boolean columns cleanly to nullable Int64/float while preserving NaN
    for col in ml_df.columns:
        if ml_df[col].dtype == bool:
            ml_df[col] = ml_df[col].astype(int)

    ml_csv.parent.mkdir(parents=True, exist_ok=True)
    ml_df.to_csv(ml_csv, index=False)
    return ml_df

