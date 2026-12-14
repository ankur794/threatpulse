#!/usr/bin/env python3
"""Train all ThreatPulse ML models.

Usage:
    python scripts/train_models.py --data synthetic   # Demo mode (default)
    python scripts/train_models.py --data unsw        # Real UNSW-NB15 data
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
from sklearn.model_selection import train_test_split
from loguru import logger

from config.settings import settings
from src.data_pipeline.feature_engineering import encode_labels, scale_features, compute_balanced_weights
from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier
from models.model_registry import ModelRegistry


def train_synthetic():
    """Train on synthetic demo data."""
    from src.data_pipeline.ingestion import load_csv
    from src.data_pipeline.preprocessing import preprocess
    from src.data_pipeline.feature_engineering import prepare_features, get_feature_columns

    sample_path = settings.data.sample_dir / "sample_flows.csv"
    if not sample_path.exists():
        logger.error(f"Sample data not found at {sample_path}. Run generate_sample_data.py first.")
        sys.exit(1)

    logger.info("=" * 60)
    logger.info("Training on SYNTHETIC demo data")
    logger.info("WARNING: Synthetic accuracy is NOT real-world performance")
    logger.info("=" * 60)

    df = load_csv(sample_path)
    df = preprocess(df)
    df = prepare_features(df)

    feature_cols = get_feature_columns()
    X = df[feature_cols].values
    y_labels = df["label"]
    y_encoded, label_encoder = encode_labels(y_labels)
    label_names = list(label_encoder.classes_)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded,
        test_size=settings.model.test_size,
        random_state=settings.model.random_state,
        stratify=y_encoded,
    )
    X_train_raw = X_train.copy()
    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    return X_train_scaled, X_test_scaled, y_train, y_test, scaler, label_encoder, label_names, feature_cols, X_train_raw


def train_unsw():
    """Train on UNSW-NB15 real dataset (official train/test split)."""
    from src.data_pipeline.unsw_loader import load_unsw_split, prepare_unsw_features
    from src.data_pipeline.feature_engineering import scale_features

    logger.info("=" * 60)
    logger.info("Training on UNSW-NB15 real dataset")
    logger.info("=" * 60)

    df_train = load_unsw_split("train")
    df_test = load_unsw_split("test")

    X_train, X_test, feature_names, y_train_labels, y_test_labels = prepare_unsw_features(df_train, df_test)

    y_train_encoded, label_encoder = encode_labels(y_train_labels)
    y_test_encoded = label_encoder.transform(y_test_labels)
    label_names = list(label_encoder.classes_)

    # Fit scaler on training data only
    X_train_raw = X_train.copy()
    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    return X_train_scaled, X_test_scaled, y_train_encoded, y_test_encoded, scaler, label_encoder, label_names, feature_names, X_train_raw


def main():
    parser = argparse.ArgumentParser(description="Train ThreatPulse ML models")
    parser.add_argument("--data", choices=["synthetic", "unsw"], default="synthetic",
                        help="Data source: 'synthetic' (demo) or 'unsw' (real)")
    args = parser.parse_args()

    if args.data == "unsw":
        X_train, X_test, y_train, y_test, scaler, label_encoder, label_names, feature_cols, X_train_raw = train_unsw()
    else:
        X_train, X_test, y_train, y_test, scaler, label_encoder, label_names, feature_cols, X_train_raw = train_synthetic()

    registry = ModelRegistry()

    # --- Anomaly Detector ---
    logger.info("=" * 60)
    logger.info("Training Anomaly Detector (Isolation Forest)")
    logger.info("=" * 60)

    if args.data == "unsw":
        # Train on Normal class only for proper anomaly detection
        normal_idx = label_encoder.transform(["Normal"])[0]
        normal_mask = y_train == normal_idx
        logger.info(f"Training Isolation Forest on {normal_mask.sum()} Normal flows only")
        anomaly_detector = AnomalyDetector()
        anomaly_detector.fit(X_train[normal_mask])
    else:
        anomaly_detector = AnomalyDetector()
        anomaly_detector.fit(X_train)
    registry.save(anomaly_detector, "anomaly_detector")

    # --- Threat Classifier ---
    logger.info("=" * 60)
    logger.info("Training Threat Classifier (XGBoost)")
    logger.info("=" * 60)
    n_classes = len(label_names)
    classifier = ThreatClassifier(n_classes=n_classes)

    # Use balanced sample weights to handle class imbalance
    sample_weights = compute_balanced_weights(y_train)
    classifier.fit(X_train, y_train, feature_names=feature_cols, sample_weight=sample_weights)

    metrics = classifier.evaluate(X_test, y_test, label_names=label_names)
    logger.info(f"Test accuracy: {metrics['accuracy']:.4f}")

    # Print per-class metrics
    for cls in label_names:
        if cls in metrics["report"]:
            r = metrics["report"][cls]
            logger.info(f"  {cls}: precision={r['precision']:.3f} recall={r['recall']:.3f} f1={r['f1-score']:.3f}")

    # Macro F1
    macro_f1 = metrics["report"].get("macro avg", {}).get("f1-score", 0)
    logger.info(f"Macro F1: {macro_f1:.4f}")

    registry.save(classifier, "threat_classifier", metadata={
        "accuracy": metrics["accuracy"],
        "macro_f1": macro_f1,
        "label_names": label_names,
        "data_source": args.data,
    })

    registry.save(scaler, "scaler")
    registry.save(label_encoder, "label_encoder")

    # Save benign medians for SHAP explanations
    benign_class = "Normal" if args.data == "unsw" else "Benign"
    benign_idx = label_encoder.transform([benign_class])[0]
    benign_mask = y_train == benign_idx
    if benign_mask.sum() > 0:
        benign_medians = dict(zip(feature_cols, np.median(X_train_raw[benign_mask], axis=0)))
        registry.save(benign_medians, "benign_medians")
        logger.info(f"Saved benign medians from {benign_mask.sum()} {benign_class} training samples")

    registry.save(metrics, "evaluation_metrics", metadata={
        "label_names": label_names,
        "data_source": args.data,
    })

    logger.info("=" * 60)
    logger.info("All models trained and saved successfully!")
    logger.info(f"Data source: {args.data}")
    logger.info(f"Models: {registry.list_models()}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
