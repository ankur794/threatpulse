"""Cross-dataset feature alignment between UNSW-NB15 and CIC-IDS2017.

Only 11 features genuinely exist in both datasets (different tools: Argus/Bro
vs CICFlowMeter). No approximations -- features without a true counterpart
in the other dataset are excluded to avoid confounding the measurement.
"""

import pandas as pd
import numpy as np
from loguru import logger


# 11 canonical features shared between UNSW-NB15 and CIC-IDS2017
SHARED_FEATURE_NAMES = [
    "duration_s",
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "fwd_iat_mean_ms",
    "bwd_iat_mean_ms",
    "fwd_iat_std_ms",
    "bwd_iat_std_ms",
    "fwd_pkt_len_mean",
    "bwd_pkt_len_mean",
]

# Mapping: canonical name -> UNSW-NB15 column name
_UNSW_COLUMN_MAP = {
    "duration_s": "dur",
    "fwd_packets": "spkts",
    "bwd_packets": "dpkts",
    "fwd_bytes": "sbytes",
    "bwd_bytes": "dbytes",
    "fwd_iat_mean_ms": "sinpkt",
    "bwd_iat_mean_ms": "dinpkt",
    "fwd_iat_std_ms": "sjit",      # jitter, not identical to IAT std but closely related
    "bwd_iat_std_ms": "djit",      # jitter, not identical to IAT std but closely related
    "fwd_pkt_len_mean": "smean",
    "bwd_pkt_len_mean": "dmean",
}

# Mapping: canonical name -> CIC-IDS2017 column name
_CIC_COLUMN_MAP = {
    "duration_s": "Flow Duration",
    "fwd_packets": "Total Fwd Packets",
    "bwd_packets": "Total Backward Packets",
    "fwd_bytes": "Total Length of Fwd Packets",
    "bwd_bytes": "Total Length of Bwd Packets",
    "fwd_iat_mean_ms": "Fwd IAT Mean",
    "bwd_iat_mean_ms": "Bwd IAT Mean",
    "fwd_iat_std_ms": "Fwd IAT Std",
    "bwd_iat_std_ms": "Bwd IAT Std",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
}

# CIC columns that need unit conversion (microseconds -> target unit)
_CIC_CONVERSIONS = {
    "duration_s": 1_000_000,       # microseconds -> seconds
    "fwd_iat_mean_ms": 1_000,      # microseconds -> milliseconds
    "bwd_iat_mean_ms": 1_000,      # microseconds -> milliseconds
    "fwd_iat_std_ms": 1_000,       # microseconds -> milliseconds
    "bwd_iat_std_ms": 1_000,       # microseconds -> milliseconds
}

# UNSW-NB15 label -> binary
_UNSW_BINARY = {"Normal": 0}  # everything else -> 1

# CIC-IDS2017 label -> binary
_CIC_BINARY = {"BENIGN": 0}  # everything else -> 1

# Multi-class label mapping (3 classes present in BOTH datasets)
_UNSW_MULTI = {
    "Normal": "Normal",
    "DoS": "DoS",
    "Reconnaissance": "Reconnaissance",
}

_CIC_MULTI = {
    "BENIGN": "Normal",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DoS",
    "PortScan": "Reconnaissance",
}

MULTI_CLASS_NAMES = ["Normal", "DoS", "Reconnaissance"]


def align_unsw(df: pd.DataFrame) -> pd.DataFrame:
    """Extract and rename 11 shared features from an UNSW-NB15 DataFrame.

    UNSW features are already in the correct units (dur in seconds,
    sinpkt/dinpkt/sjit/djit in milliseconds).

    Args:
        df: UNSW-NB15 DataFrame with original column names.

    Returns:
        DataFrame with 11 canonical feature columns.
    """
    result = pd.DataFrame()
    for canonical, unsw_col in _UNSW_COLUMN_MAP.items():
        if unsw_col not in df.columns:
            raise KeyError(f"UNSW column '{unsw_col}' not found. Available: {list(df.columns)}")
        result[canonical] = pd.to_numeric(df[unsw_col], errors="coerce").fillna(0)

    logger.info(f"Aligned {len(SHARED_FEATURE_NAMES)} UNSW features to canonical names")
    return result


def align_cic(df: pd.DataFrame) -> pd.DataFrame:
    """Extract, convert, and rename 11 shared features from a CIC-IDS2017 DataFrame.

    Unit conversions:
    - Flow Duration: microseconds -> seconds (/ 1,000,000)
    - Fwd/Bwd IAT Mean/Std: microseconds -> milliseconds (/ 1,000)

    Args:
        df: CIC-IDS2017 DataFrame with original column names (whitespace-stripped).

    Returns:
        DataFrame with 11 canonical feature columns.
    """
    result = pd.DataFrame()
    for canonical, cic_col in _CIC_COLUMN_MAP.items():
        if cic_col not in df.columns:
            raise KeyError(f"CIC column '{cic_col}' not found. Available: {list(df.columns)}")
        values = pd.to_numeric(df[cic_col], errors="coerce").fillna(0)

        # Apply unit conversion if needed
        if canonical in _CIC_CONVERSIONS:
            values = values / _CIC_CONVERSIONS[canonical]

        result[canonical] = values

    logger.info(f"Aligned {len(SHARED_FEATURE_NAMES)} CIC features to canonical names")
    return result


def map_labels_binary(labels: pd.Series, source: str) -> pd.Series:
    """Map labels to binary (0=Normal/BENIGN, 1=Attack).

    Args:
        labels: Series of string labels.
        source: "unsw" or "cic".

    Returns:
        Series of 0/1 integers.
    """
    labels = labels.astype(str).str.strip()
    if source == "unsw":
        return (labels != "Normal").astype(int)
    elif source == "cic":
        return (labels != "BENIGN").astype(int)
    else:
        raise ValueError(f"Unknown source: {source}. Use 'unsw' or 'cic'.")


def map_labels_multi(labels: pd.Series, source: str) -> pd.Series:
    """Map labels to 3-class canonical names (Normal, DoS, Reconnaissance).

    Labels not present in both datasets are set to NaN (should be dropped).

    Args:
        labels: Series of string labels.
        source: "unsw" or "cic".

    Returns:
        Series of canonical label strings, with NaN for unmapped classes.
    """
    labels = labels.astype(str).str.strip()
    if source == "unsw":
        mapping = _UNSW_MULTI
    elif source == "cic":
        mapping = _CIC_MULTI
    else:
        raise ValueError(f"Unknown source: {source}. Use 'unsw' or 'cic'.")

    mapped = labels.map(mapping)
    n_unmapped = mapped.isna().sum()
    if n_unmapped > 0:
        logger.info(f"Dropped {n_unmapped}/{len(labels)} rows with unmapped {source} labels")
    return mapped


def prepare_aligned_features(
    df_train: pd.DataFrame,
    df_test: pd.DataFrame,
    src_train: str,
    src_test: str,
    mode: str,
) -> tuple[np.ndarray, np.ndarray, list[str], np.ndarray, np.ndarray]:
    """Full alignment pipeline: extract features, map labels, drop NaN rows.

    Args:
        df_train: Training DataFrame (raw, with original columns).
        df_test: Testing DataFrame (raw, with original columns).
        src_train: Source of training data ("unsw" or "cic").
        src_test: Source of testing data ("unsw" or "cic").
        mode: "binary" or "multi".

    Returns:
        (X_train, X_test, feature_names, y_train, y_test) where X arrays
        are float64 and y arrays are int64 (binary) or encoded ints (multi).
    """
    # Align features
    align_fn = {"unsw": align_unsw, "cic": align_cic}
    X_train_df = align_fn[src_train](df_train)
    X_test_df = align_fn[src_test](df_test)

    # Get label columns
    label_col_train = "label" if src_train == "unsw" else "Label"
    label_col_test = "label" if src_test == "unsw" else "Label"
    labels_train = df_train[label_col_train]
    labels_test = df_test[label_col_test]

    # Map labels
    if mode == "binary":
        y_train = map_labels_binary(labels_train, src_train)
        y_test = map_labels_binary(labels_test, src_test)
    elif mode == "multi":
        y_train_mapped = map_labels_multi(labels_train, src_train)
        y_test_mapped = map_labels_multi(labels_test, src_test)

        # Drop rows where labels are unmapped (NaN)
        train_mask = y_train_mapped.notna()
        test_mask = y_test_mapped.notna()

        X_train_df = X_train_df[train_mask.values].reset_index(drop=True)
        X_test_df = X_test_df[test_mask.values].reset_index(drop=True)
        y_train_mapped = y_train_mapped[train_mask].reset_index(drop=True)
        y_test_mapped = y_test_mapped[test_mask].reset_index(drop=True)

        # Encode to integers (consistent ordering)
        label_to_int = {name: i for i, name in enumerate(MULTI_CLASS_NAMES)}
        y_train = y_train_mapped.map(label_to_int).astype(int)
        y_test = y_test_mapped.map(label_to_int).astype(int)
    else:
        raise ValueError(f"Unknown mode: {mode}. Use 'binary' or 'multi'.")

    feature_names = list(SHARED_FEATURE_NAMES)
    X_train = X_train_df.values.astype(np.float64)
    X_test = X_test_df.values.astype(np.float64)

    logger.info(f"Aligned: {X_train.shape[0]} train, {X_test.shape[0]} test, "
                f"{len(feature_names)} features, mode={mode}")
    return X_train, X_test, feature_names, y_train.values, y_test.values
