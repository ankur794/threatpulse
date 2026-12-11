"""Feature engineering — derived features, encoding, scaling, selection.

Supports two feature sets:
  - 'synthetic': 23 features derived from CIC-IDS-style columns (demo mode)
  - 'unsw': 42+ features from UNSW-NB15 (real evaluation)
"""

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight
from loguru import logger


NUMERIC_FEATURES = [
    "duration", "total_fwd_packets", "total_bwd_packets",
    "total_fwd_bytes", "total_bwd_bytes",
    "fwd_packets_per_sec", "bwd_packets_per_sec",
    "flow_bytes_per_sec", "flow_packets_per_sec",
    "fwd_iat_mean", "bwd_iat_mean",
    "fin_flag_count", "syn_flag_count", "rst_flag_count",
    "psh_flag_count", "ack_flag_count",
]

DERIVED_FEATURES = [
    "bytes_ratio", "packets_ratio", "total_bytes", "total_packets",
    "avg_packet_size", "flag_total", "syn_fin_ratio",
]


def add_derived_features(df: pd.DataFrame) -> pd.DataFrame:
    """Add derived features for better ML performance."""
    df = df.copy()

    df["total_bytes"] = df["total_fwd_bytes"] + df["total_bwd_bytes"]
    df["total_packets"] = df["total_fwd_packets"] + df["total_bwd_packets"]

    df["bytes_ratio"] = np.where(
        df["total_bwd_bytes"] > 0,
        df["total_fwd_bytes"] / df["total_bwd_bytes"],
        df["total_fwd_bytes"],
    )

    df["packets_ratio"] = np.where(
        df["total_bwd_packets"] > 0,
        df["total_fwd_packets"] / df["total_bwd_packets"],
        df["total_fwd_packets"],
    )

    df["avg_packet_size"] = np.where(
        df["total_packets"] > 0,
        df["total_bytes"] / df["total_packets"],
        0,
    )

    df["flag_total"] = (
        df["fin_flag_count"] + df["syn_flag_count"] +
        df["rst_flag_count"] + df["psh_flag_count"] + df["ack_flag_count"]
    )

    df["syn_fin_ratio"] = np.where(
        df["fin_flag_count"] > 0,
        df["syn_flag_count"] / df["fin_flag_count"],
        df["syn_flag_count"],
    )

    logger.info(f"Added {len(DERIVED_FEATURES)} derived features")
    return df


def get_feature_columns() -> list[str]:
    """Return the full list of feature columns used for ML."""
    return NUMERIC_FEATURES + DERIVED_FEATURES


def encode_labels(labels: pd.Series) -> tuple[np.ndarray, LabelEncoder]:
    """Encode string labels to integers."""
    le = LabelEncoder()
    encoded = le.fit_transform(labels)
    logger.info(f"Encoded {len(le.classes_)} classes: {list(le.classes_)}")
    return encoded, le


def scale_features(
    X_train: pd.DataFrame,
    X_test: pd.DataFrame | None = None,
) -> tuple[np.ndarray, np.ndarray | None, StandardScaler]:
    """Scale features using StandardScaler."""
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test) if X_test is not None else None
    return X_train_scaled, X_test_scaled, scaler


def prepare_features(df: pd.DataFrame) -> pd.DataFrame:
    """Full feature preparation pipeline (synthetic/CIC-IDS data)."""
    df = add_derived_features(df)
    feature_cols = get_feature_columns()
    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0
    # Clip derived features
    for col in DERIVED_FEATURES:
        if col in df.columns:
            upper = np.percentile(df[col].dropna(), 99.5)
            if upper > 0:
                df[col] = df[col].clip(upper=upper)
    return df


def compute_balanced_weights(y: np.ndarray) -> np.ndarray:
    """Compute sample weights that balance class frequencies.

    Uses sklearn's 'balanced' strategy: weight_i = n_samples / (n_classes * count_i).
    This gives rare classes higher weight so the model doesn't ignore them.
    """
    weights = compute_sample_weight("balanced", y)
    logger.info(f"Computed balanced sample weights for {len(np.unique(y))} classes")
    return weights
