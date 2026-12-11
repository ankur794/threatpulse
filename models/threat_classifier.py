"""XGBoost multi-class threat classifier with SHAP integration."""

import numpy as np
import pandas as pd
from xgboost import XGBClassifier
from sklearn.metrics import classification_report, confusion_matrix
from loguru import logger

from config.settings import settings


class ThreatClassifier:
    """XGBoost-based multi-class attack classifier."""

    def __init__(self, n_classes: int = 6):
        self.n_classes = n_classes
        self.model = XGBClassifier(
            n_estimators=settings.model.classifier_n_estimators,
            max_depth=settings.model.classifier_max_depth,
            learning_rate=0.1,
            objective="multi:softprob",
            num_class=n_classes,
            eval_metric="mlogloss",
            random_state=settings.model.random_state,
            n_jobs=-1,
            use_label_encoder=False,
        )
        self.is_fitted = False
        self.feature_names: list[str] = []

    def fit(
        self,
        X: np.ndarray,
        y: np.ndarray,
        feature_names: list[str] | None = None,
        sample_weight: np.ndarray | None = None,
    ) -> "ThreatClassifier":
        logger.info(f"Training XGBoost classifier: {X.shape[0]} samples, {self.n_classes} classes")
        self.model.fit(X, y, sample_weight=sample_weight)
        self.is_fitted = True
        self.feature_names = feature_names or [f"f{i}" for i in range(X.shape[1])]
        logger.info("XGBoost training complete")
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict(X)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(X)

    def classification_confidence(self, X: np.ndarray) -> np.ndarray:
        """Return the max probability for each sample as confidence."""
        proba = self.predict_proba(X)
        return proba.max(axis=1)

    def evaluate(self, X: np.ndarray, y: np.ndarray, label_names: list[str] | None = None) -> dict:
        """Evaluate and return metrics."""
        y_pred = self.predict(X)
        report = classification_report(y, y_pred, target_names=label_names, output_dict=True)
        cm = confusion_matrix(y, y_pred)
        accuracy = report["accuracy"]
        logger.info(f"Classification accuracy: {accuracy:.4f}")
        return {
            "accuracy": accuracy,
            "report": report,
            "confusion_matrix": cm,
            "y_pred": y_pred,
        }

    def get_feature_importance(self) -> pd.DataFrame:
        """Return feature importance as a sorted DataFrame."""
        importance = self.model.feature_importances_
        df = pd.DataFrame({
            "feature": self.feature_names,
            "importance": importance,
        }).sort_values("importance", ascending=False).reset_index(drop=True)
        return df

    def compute_shap_values(self, X: np.ndarray, max_samples: int = 500) -> dict:
        """Compute SHAP values for model interpretability."""
        import shap
        if len(X) > max_samples:
            idx = np.random.choice(len(X), max_samples, replace=False)
            X_sample = X[idx]
        else:
            X_sample = X

        explainer = shap.TreeExplainer(self.model)
        shap_values = explainer.shap_values(X_sample)
        logger.info(f"SHAP values computed for {len(X_sample)} samples")
        return {
            "shap_values": shap_values,
            "X_sample": X_sample,
            "explainer": explainer,
            "feature_names": self.feature_names,
        }
