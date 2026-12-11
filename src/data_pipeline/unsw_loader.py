"""UNSW-NB15 dataset loader.

Loads the official UNSW-NB15 training and testing CSVs, maps attack categories
to 7 classes, and returns clean DataFrames ready for feature engineering.

Dataset: https://research.unsw.edu.au/projects/unsw-nb15-dataset
Paper: Moustafa & Slay (2015), "UNSW-NB15: A Comprehensive Data Set for
       Network Intrusion Detection Systems"
"""

import pandas as pd
import numpy as np
from pathlib import Path
from loguru import logger

from config.settings import settings

# Official UNSW-NB15 column names (training/testing CSVs)
UNSW_EXPECTED_COLUMNS = [
    "id", "dur", "proto", "service", "state",
    "spkts", "dpkts", "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload", "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit",
    "swin", "stcpb", "dtcpb", "dwin",
    "tcprtt", "synack", "ackdat",
    "smean", "dmean",
    "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm",
    "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
    "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd",
    "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
    "attack_cat", "label",
]

# Numeric features used for ML (excludes id, attack_cat, label, and categoricals)
UNSW_NUMERIC_FEATURES = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload", "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit",
    "swin", "stcpb", "dtcpb", "dwin",
    "tcprtt", "synack", "ackdat",
    "smean", "dmean",
    "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm",
    "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
    "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd",
    "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
]

# Categorical columns to one-hot encode
UNSW_CATEGORICAL_FEATURES = ["proto", "service", "state"]

# Map UNSW-NB15's 9 attack categories + Normal → 7 classes
# Rare classes (Analysis <2700, Backdoor <2300, Shellcode <1500, Worms <200)
# are grouped into "Other" for meaningful per-class metrics.
UNSW_CATEGORY_MAP = {
    "Normal": "Normal",
    "": "Normal",
    "Generic": "Generic",
    "Exploits": "Exploits",
    "Fuzzers": "Fuzzers",
    "DoS": "DoS",
    "Reconnaissance": "Reconnaissance",
    "Analysis": "Other",
    "Backdoor": "Other",
    "Shellcode": "Other",
    "Worms": "Other",
}

UNSW_CLASS_NAMES = ["Normal", "DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance", "Other"]


def _get_unsw_dir() -> Path:
    return settings.data.raw_dir / "unsw_nb15"


def load_unsw_split(split: str = "train") -> pd.DataFrame:
    """Load one split of UNSW-NB15.

    Args:
        split: "train" or "test"

    Returns:
        DataFrame with numeric features, one-hot categoricals, and 'label' column.
    """
    unsw_dir = _get_unsw_dir()
    if split == "train":
        path = unsw_dir / "UNSW_NB15_training-set.csv"
    elif split == "test":
        path = unsw_dir / "UNSW_NB15_testing-set.csv"
    else:
        raise ValueError(f"Unknown split: {split}. Use 'train' or 'test'.")

    if not path.exists():
        raise FileNotFoundError(
            f"UNSW-NB15 {split} set not found at {path}. "
            f"Download from https://research.unsw.edu.au/projects/unsw-nb15-dataset "
            f"and place CSVs in {unsw_dir}/"
        )

    logger.info(f"Loading UNSW-NB15 {split} set from {path}")
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    # Drop the id column (data leakage risk — just a row index)
    if "id" in df.columns:
        df = df.drop(columns=["id"])

    # Map attack_cat → our 7-class label
    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].fillna("").astype(str).str.strip()
        df["label"] = df["attack_cat"].map(UNSW_CATEGORY_MAP)
        # Fallback: use binary label column if attack_cat mapping failed
        unmapped = df["label"].isna()
        if unmapped.any():
            logger.warning(f"{unmapped.sum()} rows with unmapped attack_cat, using binary label")
            if "label" in df.columns:
                df.loc[unmapped, "label"] = df.loc[unmapped, "label"].apply(
                    lambda x: "Normal" if x == 0 else "Other"
                )
            else:
                df.loc[unmapped, "label"] = "Other"
        # Drop attack_cat to prevent leakage
        df = df.drop(columns=["attack_cat"])
    elif "label" in df.columns:
        # Only binary label available
        df["label"] = df["label"].apply(lambda x: "Normal" if x == 0 else "Other")

    # Clean numeric columns
    for col in UNSW_NUMERIC_FEATURES:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    # Replace inf values
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan).fillna(0)

    logger.info(f"Loaded {len(df)} rows, label distribution: {df['label'].value_counts().to_dict()}")
    return df


def prepare_unsw_features(
    df_train: pd.DataFrame,
    df_test: pd.DataFrame | None = None,
) -> tuple[np.ndarray, np.ndarray | None, list[str], pd.Series, pd.Series | None]:
    """Extract and encode features from UNSW-NB15 DataFrames.

    Fits one-hot encoding on training data only (no data leakage).

    Returns:
        (X_train, X_test, feature_names, y_train, y_test)
    """
    # Separate labels
    y_train = df_train["label"]
    y_test = df_test["label"] if df_test is not None else None

    # Numeric features
    num_cols = [c for c in UNSW_NUMERIC_FEATURES if c in df_train.columns]
    X_train_num = df_train[num_cols].values.astype(np.float64)
    X_test_num = df_test[num_cols].values.astype(np.float64) if df_test is not None else None

    # One-hot encode categoricals (fit on train only)
    cat_cols = [c for c in UNSW_CATEGORICAL_FEATURES if c in df_train.columns]
    feature_names = list(num_cols)

    if cat_cols:
        # Get categories from training set only
        train_cats = df_train[cat_cols].astype(str).fillna("unknown")
        combined_dummies_train = pd.get_dummies(train_cats, prefix=cat_cols, dtype=np.float64)

        if df_test is not None:
            test_cats = df_test[cat_cols].astype(str).fillna("unknown")
            combined_dummies_test = pd.get_dummies(test_cats, prefix=cat_cols, dtype=np.float64)
            # Align test columns to train (add missing, drop extra)
            combined_dummies_test = combined_dummies_test.reindex(
                columns=combined_dummies_train.columns, fill_value=0.0
            )
        else:
            combined_dummies_test = None

        feature_names += list(combined_dummies_train.columns)
        X_train_num = np.hstack([X_train_num, combined_dummies_train.values])
        if X_test_num is not None and combined_dummies_test is not None:
            X_test_num = np.hstack([X_test_num, combined_dummies_test.values])

    logger.info(f"Prepared {len(feature_names)} features ({len(num_cols)} numeric + "
                f"{len(feature_names) - len(num_cols)} one-hot)")
    return X_train_num, X_test_num, feature_names, y_train, y_test


def unsw_available() -> bool:
    """Check if UNSW-NB15 dataset files are present."""
    unsw_dir = _get_unsw_dir()
    train = unsw_dir / "UNSW_NB15_training-set.csv"
    test = unsw_dir / "UNSW_NB15_testing-set.csv"
    return train.exists() and test.exists()
