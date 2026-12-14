"""Detection engine — orchestrates the full pipeline."""

import uuid
import numpy as np
import pandas as pd
from datetime import datetime
from loguru import logger

from config.settings import settings
from src.data_pipeline.ingestion import load_csv
from src.data_pipeline.preprocessing import preprocess
from src.data_pipeline.feature_engineering import prepare_features, get_feature_columns
from src.data_pipeline.schemas import DetectionResult
from src.threat_intel.threat_correlator import ThreatCorrelator
from src.detection.alert_manager import AlertManager
from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier
from models.risk_scorer import RiskScorer
from models.model_registry import ModelRegistry


class ThreatDetector:
    """Full detection pipeline: anomaly → classify → correlate → score → alert."""

    def __init__(self):
        self.registry = ModelRegistry()
        self.correlator = ThreatCorrelator()
        self.risk_scorer = RiskScorer()
        self.alert_manager = AlertManager()
        self.anomaly_detector: AnomalyDetector | None = None
        self.classifier: ThreatClassifier | None = None
        self.scaler = None
        self.label_encoder = None
        self._load_models()

    def _load_models(self):
        try:
            self.anomaly_detector = self.registry.load("anomaly_detector")
            self.classifier = self.registry.load("threat_classifier")
            self.scaler = self.registry.load("scaler")
            self.label_encoder = self.registry.load("label_encoder")
            logger.info("All models loaded successfully")
        except FileNotFoundError as e:
            logger.warning(f"Models not found: {e}. Train models first.")

    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        """Run full detection pipeline on a DataFrame of network flows."""
        if self.anomaly_detector is None or self.classifier is None:
            raise RuntimeError("Models not loaded. Run train_models.py first.")

        logger.info(f"Running detection on {len(df)} flows")

        # Preprocess and engineer features
        df = preprocess(df)
        df = prepare_features(df)
        feature_cols = get_feature_columns()
        X = df[feature_cols].values
        X_scaled = self.scaler.transform(X)

        # Stage 1: Anomaly detection
        anomaly_preds = self.anomaly_detector.predict(X_scaled)
        anomaly_scores = self.anomaly_detector.anomaly_scores(X_scaled)

        # Stage 2: Classification
        class_preds = self.classifier.predict(X_scaled)
        class_labels = self.label_encoder.inverse_transform(class_preds)
        class_confidences = self.classifier.classification_confidence(X_scaled)

        # Stage 3: Threat intel correlation
        src_ips = df["src_ip"].tolist()
        intel_scores = np.array([self.correlator.compute_intel_score(ip) for ip in src_ips])

        # Stage 4: Risk scoring
        is_attack = np.array([label != "Benign" for label in class_labels])
        risk_scores, severities = self.risk_scorer.batch_score(
            anomaly_scores, class_confidences, intel_scores, src_ips, is_attack,
        )

        # Extract frequency scores (computed inside batch_score)
        frequency_scores = np.array([self.risk_scorer.frequency_score(ip) for ip in src_ips])

        # Build results DataFrame
        results = df.copy()
        results["flow_id"] = [str(uuid.uuid4())[:12] for _ in range(len(df))]
        results["anomaly_score"] = anomaly_scores
        results["anomaly_flag"] = anomaly_preds
        results["predicted_label"] = class_labels
        results["classification_confidence"] = class_confidences
        results["intel_score"] = intel_scores
        results["frequency_score"] = frequency_scores
        results["risk_score"] = risk_scores
        results["severity"] = severities

        # Stage 5: Generate alerts for non-benign detections
        attack_mask = results["predicted_label"] != "Benign"
        for _, row in results[attack_mask].iterrows():
            self.alert_manager.create_alert(
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                severity=row["severity"],
                risk_score=row["risk_score"],
                attack_type=row["predicted_label"],
                description=f"{row['predicted_label']} detected from {row['src_ip']} → {row['dst_ip']} "
                            f"(risk: {row['risk_score']:.1f})",
                detection_ids=[row["flow_id"]],
                timestamp=pd.to_datetime(row["timestamp"]) if isinstance(row["timestamp"], str) else row["timestamp"],
            )

        n_attacks = attack_mask.sum()
        logger.info(f"Detection complete: {n_attacks} attacks detected, "
                     f"{len(self.alert_manager.alerts)} alerts generated")
        return results

    def detect_file(self, path: str) -> pd.DataFrame:
        """Load and detect from a CSV file."""
        df = load_csv(path)
        return self.detect(df)

    def get_alerts(self, **kwargs) -> list:
        return self.alert_manager.get_alerts(**kwargs)

    def get_alert_summary(self) -> dict:
        return self.alert_manager.get_alert_summary()
