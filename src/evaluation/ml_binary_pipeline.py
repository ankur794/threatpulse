"""Binary ML pipeline for CIC-IDS2017 GeneratedLabelledFlows.

Maps CIC feature columns to our schema (NUMERIC_FEATURES), applies existing
feature engineering, trains a binary XGBoost classifier, and returns predictions.

Feature mapping from CIC GeneratedLabelledFlows to our 16 base NUMERIC_FEATURES:

| Our Feature            | CIC Column                     | Conversion        |
|------------------------|--------------------------------|--------------------|
| duration               | Flow Duration (us)             | / 1_000_000       |
| total_fwd_packets      | Total Fwd Packets              | none              |
| total_bwd_packets      | Total Backward Packets         | none              |
| total_fwd_bytes        | Total Length of Fwd Packets    | none              |
| total_bwd_bytes        | Total Length of Bwd Packets    | none              |
| fwd_packets_per_sec    | Fwd Packets/s                  | none              |
| bwd_packets_per_sec    | Bwd Packets/s                  | none              |
| flow_bytes_per_sec     | Flow Bytes/s                   | none              |
| flow_packets_per_sec   | Flow Packets/s                 | none              |
| fwd_iat_mean           | Fwd IAT Mean (us)              | none (keep as us) |
| bwd_iat_mean           | Bwd IAT Mean (us)              | none (keep as us) |
| fin_flag_count         | FIN Flag Count                 | none              |
| syn_flag_count         | SYN Flag Count                 | none              |
| rst_flag_count         | RST Flag Count                 | none              |
| psh_flag_count         | PSH Flag Count                 | none              |
| ack_flag_count         | ACK Flag Count                 | none              |
"""

import numpy as np
import pandas as pd
from loguru import logger
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support, roc_auc_score,
    confusion_matrix,
)

from src.data_pipeline.feature_engineering import (
    prepare_features, get_feature_columns, scale_features,
    compute_balanced_weights,
)
from models.threat_classifier import ThreatClassifier


# CIC column -> our schema column
CIC_TO_SCHEMA = {
    "Flow Duration": "duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_fwd_bytes",
    "Total Length of Bwd Packets": "total_bwd_bytes",
    "Fwd Packets/s": "fwd_packets_per_sec",
    "Bwd Packets/s": "bwd_packets_per_sec",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Bwd IAT Mean": "bwd_iat_mean",
    "FIN Flag Count": "fin_flag_count",
    "SYN Flag Count": "syn_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "ACK Flag Count": "ack_flag_count",
}


def map_cic_to_schema(df: pd.DataFrame) -> pd.DataFrame:
    """Rename CIC columns to our schema and apply unit conversions.

    Args:
        df: DataFrame with CIC GeneratedLabelledFlows columns.

    Returns:
        DataFrame with our schema column names. Original columns preserved.
    """
    df = df.copy()

    # Rename columns that exist
    rename_map = {}
    missing_cic = []
    for cic_col, our_col in CIC_TO_SCHEMA.items():
        if cic_col in df.columns:
            rename_map[cic_col] = our_col
        else:
            missing_cic.append(cic_col)

    if missing_cic:
        logger.warning(f"Missing CIC columns (will be filled with 0): {missing_cic}")

    df = df.rename(columns=rename_map)

    # Convert Flow Duration from microseconds to seconds
    if "duration" in df.columns:
        df["duration"] = df["duration"] / 1_000_000

    # Fill any missing schema columns with 0
    for our_col in CIC_TO_SCHEMA.values():
        if our_col not in df.columns:
            df[our_col] = 0

    return df


def make_binary_labels(df: pd.DataFrame) -> np.ndarray:
    """Convert CIC labels to binary: BENIGN=0, everything else=1.

    Args:
        df: DataFrame with 'Label' column.

    Returns:
        NumPy array of binary labels (0 or 1).
    """
    labels = (df["Label"].str.upper() != "BENIGN").astype(int).values
    n_benign = (labels == 0).sum()
    n_attack = (labels == 1).sum()
    logger.info(f"Binary labels: {n_benign} benign (0), {n_attack} attack (1)")
    return labels


def train_binary_model(
    df: pd.DataFrame,
    test_size: float = 0.3,
    seed: int = 42,
) -> dict:
    """Train a binary XGBoost on CIC flows and evaluate.

    Args:
        df: DataFrame with CIC features and 'Label' column,
            already mapped to our schema via map_cic_to_schema().
        test_size: Fraction for test set.
        seed: Random seed.

    Returns:
        Dict with keys: model, scaler, metrics, y_test, y_pred, y_proba,
        test_indices, train_indices.
    """
    # Prepare features using existing pipeline
    df_feat = prepare_features(df)
    feature_cols = get_feature_columns()

    X = df_feat[feature_cols].values
    y = make_binary_labels(df)

    # Stratified split
    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X, y, np.arange(len(y)),
        test_size=test_size, random_state=seed, stratify=y,
    )

    # Scale
    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    # Train with balanced weights
    weights = compute_balanced_weights(y_train)
    classifier = ThreatClassifier(n_classes=2)
    classifier.fit(X_train_scaled, y_train, feature_names=feature_cols, sample_weight=weights)

    # Predict
    y_proba = classifier.predict_proba(X_test_scaled)
    y_pred = classifier.predict(X_test_scaled)
    if y_pred.ndim == 2:
        y_pred = y_pred.argmax(axis=1)

    # Evaluate
    metrics = _evaluate_binary(y_test, y_pred, y_proba)
    metrics["train_size"] = int(len(X_train))
    metrics["test_size"] = int(len(X_test))

    logger.info(
        f"Binary ML: accuracy={metrics['accuracy']:.4f}, "
        f"recall={metrics['attack_recall']:.4f}, "
        f"precision={metrics['attack_precision']:.4f}, "
        f"FPR={metrics['fpr']:.4f}"
    )

    return {
        "model": classifier,
        "scaler": scaler,
        "metrics": metrics,
        "y_test": y_test,
        "y_pred": y_pred,
        "y_proba": y_proba,
        "test_indices": idx_test,
        "train_indices": idx_train,
        "feature_cols": feature_cols,
    }


def predict_on_test_set(
    df: pd.DataFrame,
    model_result: dict,
) -> np.ndarray:
    """Run ML predictions on a specific subset of flows (e.g. the test set).

    Args:
        df: Full DataFrame (already mapped to schema).
        model_result: Output from train_binary_model().

    Returns:
        Array of binary predictions for the test set rows.
    """
    return model_result["y_pred"]


def train_temporal_model(
    df_train: pd.DataFrame,
    df_test: pd.DataFrame,
    seed: int = 42,
) -> dict:
    """Train on Monday-Thursday, test on all Friday flows (stretch experiment).

    Args:
        df_train: Monday-Thursday flows, already mapped to our schema.
        df_test: Friday flows, already mapped to our schema.
        seed: Random seed.

    Returns:
        Same structure as train_binary_model().
    """
    df_train_feat = prepare_features(df_train)
    df_test_feat = prepare_features(df_test)
    feature_cols = get_feature_columns()

    X_train = df_train_feat[feature_cols].values
    y_train = make_binary_labels(df_train)
    X_test = df_test_feat[feature_cols].values
    y_test = make_binary_labels(df_test)

    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    weights = compute_balanced_weights(y_train)
    classifier = ThreatClassifier(n_classes=2)
    classifier.fit(X_train_scaled, y_train, feature_names=feature_cols, sample_weight=weights)

    y_proba = classifier.predict_proba(X_test_scaled)
    y_pred = classifier.predict(X_test_scaled)
    if y_pred.ndim == 2:
        y_pred = y_pred.argmax(axis=1)

    metrics = _evaluate_binary(y_test, y_pred, y_proba)
    metrics["train_size"] = int(len(X_train))
    metrics["test_size"] = int(len(X_test))

    logger.info(
        f"Temporal ML: accuracy={metrics['accuracy']:.4f}, "
        f"recall={metrics['attack_recall']:.4f}, "
        f"FPR={metrics['fpr']:.4f}"
    )

    return {
        "model": classifier,
        "scaler": scaler,
        "metrics": metrics,
        "y_test": y_test,
        "y_pred": y_pred,
        "y_proba": y_proba,
        "feature_cols": feature_cols,
    }


def _evaluate_binary(y_true, y_pred, y_proba):
    """Compute binary classification metrics."""
    accuracy = accuracy_score(y_true, y_pred)
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, average=None, zero_division=0,
    )
    macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", zero_division=0,
    )

    try:
        roc = roc_auc_score(y_true, y_proba[:, 1])
    except (ValueError, IndexError):
        roc = float("nan")

    cm = confusion_matrix(y_true, y_pred)

    # FPR = FP / (FP + TN) where Normal=0
    if cm.shape[0] >= 2:
        tn = cm[0, 0]
        fp = cm[0, 1]
        fn = cm[1, 0]
        tp = cm[1, 1]
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    else:
        tn = fp = fn = tp = 0
        fpr = 0.0

    return {
        "accuracy": round(float(accuracy), 4),
        "macro_f1": round(float(macro_f1), 4),
        "roc_auc": round(float(roc), 4) if not np.isnan(roc) else None,
        "fpr": round(float(fpr), 4),
        "benign_precision": round(float(precision[0]), 4) if len(precision) > 0 else 0.0,
        "benign_recall": round(float(recall[0]), 4) if len(recall) > 0 else 0.0,
        "attack_precision": round(float(precision[1]), 4) if len(precision) > 1 else 0.0,
        "attack_recall": round(float(recall[1]), 4) if len(recall) > 1 else 0.0,
        "attack_f1": round(float(f1[1]), 4) if len(f1) > 1 else 0.0,
        "confusion_matrix": cm.tolist(),
    }
