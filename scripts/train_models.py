#!/usr/bin/env python3
"""Train all ThreatPulse ML models."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
from sklearn.model_selection import train_test_split
from loguru import logger

from config.settings import settings
from src.data_pipeline.ingestion import load_csv
from src.data_pipeline.preprocessing import preprocess
from src.data_pipeline.feature_engineering import (
    prepare_features, get_feature_columns, encode_labels, scale_features,
)
from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier
from models.model_registry import ModelRegistry


def main():
    # Load data
    sample_path = settings.data.sample_dir / "sample_flows.csv"
    if not sample_path.exists():
        logger.error(f"Sample data not found at {sample_path}. Run generate_sample_data.py first.")
        sys.exit(1)

    df = load_csv(sample_path)
    df = preprocess(df)
    df = prepare_features(df)

    feature_cols = get_feature_columns()
    X = df[feature_cols].values
    y_labels = df["label"]

    # Encode labels
    y_encoded, label_encoder = encode_labels(y_labels)
    label_names = list(label_encoder.classes_)

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded,
        test_size=settings.model.test_size,
        random_state=settings.model.random_state,
        stratify=y_encoded,
    )

    # Scale features
    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    registry = ModelRegistry()

    # --- Anomaly Detector ---
    logger.info("=" * 60)
    logger.info("Training Anomaly Detector (Isolation Forest)")
    logger.info("=" * 60)
    anomaly_detector = AnomalyDetector()
    anomaly_detector.fit(X_train_scaled)
    registry.save(anomaly_detector, "anomaly_detector")

    # --- Threat Classifier ---
    logger.info("=" * 60)
    logger.info("Training Threat Classifier (XGBoost)")
    logger.info("=" * 60)
    n_classes = len(label_names)
    classifier = ThreatClassifier(n_classes=n_classes)
    classifier.fit(X_train_scaled, y_train, feature_names=feature_cols)
    metrics = classifier.evaluate(X_test_scaled, y_test, label_names=label_names)
    logger.info(f"Test accuracy: {metrics['accuracy']:.4f}")

    # Print per-class metrics
    for cls in label_names:
        if cls in metrics["report"]:
            r = metrics["report"][cls]
            logger.info(f"  {cls}: precision={r['precision']:.3f} recall={r['recall']:.3f} f1={r['f1-score']:.3f}")

    registry.save(classifier, "threat_classifier", metadata={
        "accuracy": metrics["accuracy"],
        "label_names": label_names,
    })

    # Save scaler and label encoder
    registry.save(scaler, "scaler")
    registry.save(label_encoder, "label_encoder")

    # Save evaluation metrics
    registry.save(metrics, "evaluation_metrics", metadata={"label_names": label_names})

    logger.info("=" * 60)
    logger.info("All models trained and saved successfully!")
    logger.info(f"Models: {registry.list_models()}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
