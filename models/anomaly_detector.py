"""Isolation Forest anomaly detector with probability normalization."""

import numpy as np
from sklearn.ensemble import IsolationForest
from loguru import logger

from config.settings import settings


class AnomalyDetector:
    """Wraps sklearn IsolationForest with normalized anomaly scores."""

    def __init__(self):
        self.model = IsolationForest(
            n_estimators=settings.model.anomaly_n_estimators,
            contamination=settings.model.anomaly_contamination,
            random_state=settings.model.random_state,
            n_jobs=-1,
        )
        self.is_fitted = False

    def fit(self, X: np.ndarray) -> "AnomalyDetector":
        logger.info(f"Training Isolation Forest on {X.shape[0]} samples, {X.shape[1]} features")
        self.model.fit(X)
        self.is_fitted = True
        logger.info("Isolation Forest training complete")
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Return binary predictions: 1 = anomaly, 0 = normal."""
        raw = self.model.predict(X)
        return (raw == -1).astype(int)

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return normalized anomaly scores in [0, 1] range.

        Higher = more anomalous. Uses decision_function which returns
        negative values for anomalies, then normalizes to [0, 1].
        """
        raw_scores = self.model.decision_function(X)
        # decision_function: negative = anomalous, positive = normal
        # Negate so higher = more anomalous
        negated = -raw_scores
        # Normalize to [0, 1]
        min_s, max_s = negated.min(), negated.max()
        if max_s - min_s > 0:
            normalized = (negated - min_s) / (max_s - min_s)
        else:
            normalized = np.zeros_like(negated)
        return normalized

    def fit_predict_scores(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Fit and return both predictions and normalized scores."""
        self.fit(X)
        predictions = self.predict(X)
        scores = self.anomaly_scores(X)
        n_anomalies = predictions.sum()
        logger.info(f"Detected {n_anomalies} anomalies ({n_anomalies/len(X)*100:.1f}%)")
        return predictions, scores
