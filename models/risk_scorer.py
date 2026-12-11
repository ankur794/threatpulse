"""Composite 4-signal risk scoring engine."""

import numpy as np
from collections import defaultdict
from loguru import logger

from config.settings import settings
from src.data_pipeline.schemas import Severity


class RiskScorer:
    """Computes composite risk scores from 4 signals.

    Signals:
        - Anomaly score (30%) — from Isolation Forest
        - Classification confidence (25%) — from XGBoost
        - Threat intel correlation (25%) — from OTX pulse matches
        - Historical frequency (20%) — repeat offender tracking
    """

    def __init__(self):
        self.weights = {
            "anomaly": settings.risk_scoring.anomaly,
            "classification": settings.risk_scoring.classification,
            "intel": settings.risk_scoring.intel,
            "frequency": settings.risk_scoring.frequency,
        }
        self.ip_history: dict[str, int] = defaultdict(int)
        self.thresholds = {
            Severity.CRITICAL: settings.risk_scoring.critical_threshold,
            Severity.HIGH: settings.risk_scoring.high_threshold,
            Severity.MEDIUM: settings.risk_scoring.medium_threshold,
            Severity.LOW: settings.risk_scoring.low_threshold,
        }

    def update_history(self, src_ip: str) -> None:
        """Track IP occurrence for frequency scoring."""
        self.ip_history[src_ip] += 1

    def frequency_score(self, src_ip: str) -> float:
        """Compute frequency score based on how often an IP appears.

        Returns a value in [0, 1] — scales logarithmically.
        """
        count = self.ip_history.get(src_ip, 0)
        if count <= 1:
            return 0.0
        return min(1.0, np.log2(count) / 5.0)

    def compute_score(
        self,
        anomaly_score: float,
        classification_confidence: float,
        intel_score: float,
        src_ip: str,
        is_attack_prediction: bool = True,
    ) -> tuple[float, str]:
        """Compute composite risk score and severity level.

        Args:
            anomaly_score: [0, 1] from Isolation Forest
            classification_confidence: [0, 1] from XGBoost
            intel_score: [0, 1] from threat intel correlation
            src_ip: Source IP for frequency tracking
            is_attack_prediction: Whether the classifier predicted an attack

        Returns:
            (risk_score, severity) where risk_score is in [0, 100]
        """
        self.update_history(src_ip)
        freq = self.frequency_score(src_ip)

        # If benign prediction, reduce classification signal
        class_signal = classification_confidence if is_attack_prediction else (1.0 - classification_confidence) * 0.3

        raw_score = (
            self.weights["anomaly"] * anomaly_score +
            self.weights["classification"] * class_signal +
            self.weights["intel"] * intel_score +
            self.weights["frequency"] * freq
        )

        risk_score = round(min(100.0, max(0.0, raw_score * 100)), 1)
        severity = self._score_to_severity(risk_score)

        return risk_score, severity

    def _score_to_severity(self, score: float) -> str:
        if score >= self.thresholds[Severity.CRITICAL]:
            return Severity.CRITICAL.value
        elif score >= self.thresholds[Severity.HIGH]:
            return Severity.HIGH.value
        elif score >= self.thresholds[Severity.MEDIUM]:
            return Severity.MEDIUM.value
        elif score >= self.thresholds[Severity.LOW]:
            return Severity.LOW.value
        else:
            return Severity.INFO.value

    def batch_score(
        self,
        anomaly_scores: np.ndarray,
        classification_confidences: np.ndarray,
        intel_scores: np.ndarray,
        src_ips: list[str],
        is_attack: np.ndarray,
    ) -> tuple[np.ndarray, list[str]]:
        """Score a batch of detections."""
        risk_scores = np.zeros(len(anomaly_scores))
        severities = []
        for i in range(len(anomaly_scores)):
            score, sev = self.compute_score(
                anomaly_scores[i],
                classification_confidences[i],
                intel_scores[i],
                src_ips[i],
                bool(is_attack[i]),
            )
            risk_scores[i] = score
            severities.append(sev)
        logger.info(f"Scored {len(risk_scores)} detections — severity distribution: "
                     f"{dict(zip(*np.unique(severities, return_counts=True)))}")
        return risk_scores, severities
